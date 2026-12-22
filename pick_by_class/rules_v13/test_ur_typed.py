"""Tests for ur_typed.py on small hand-written contracts (no project data).
  SOLC_DIR=~/.solcx python3 -I pick_by_class/rules_v13/test_ur_typed.py      # versions that are not installed are skipped"""
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ur_typed as U

BARE, UNUSED, CALL, SUCCESS = U.PIDS
IN, OUT = 'token.transferFrom(msg.sender, address(this), v);', 'token.transfer(address(pair), v);'
# version: which syntax the generated contract uses
SYNTAX = {'0.4.12': 'old', '0.4.18': 'old', '0.4.26': 'old', '0.5.17': 'mid', '0.6.12': 'new', '0.7.6': 'new', '0.8.0': 'new', '0.8.28': 'new'}

# name: (body, expected pid or None). TOKEN returns bool, VOID and VAULT return nothing.
CASES = {
    'void_token':       ('voidToken.transfer(a, v);', None),
    'void_from':        ('voidToken.transferFrom(msg.sender, a, v);', None),
    'vault':            ('vault.transfer(a, v);', None),
    'bare':             ('token.transfer(a, v);', BARE),
    'bare_from':        ('token.transferFrom(msg.sender, a, v);', BARE),
    'bare_cast':        ('Token(a).transfer(a, v);', BARE),
    'bare_in_if':       ('if (v > 0) token.transfer(a, v);', BARE),
    'bare_in_else':     ('if (v == 0) return; else token.transfer(a, v);', BARE),
    'bare_in_for':      ('for (uint i = 0; i < v; i++) token.transfer(a, v);', BARE),
    'stored_unused':    ('bool ok = token.transfer(a, v);', UNUSED),
    'assigned_unused':  ('bool ok; ok = token.transfer(a, v);', UNUSED),
    'stored_mentioned': ('bool ok = token.transfer(a, v); ok;', UNUSED),
    'stored_required':  ('bool ok = token.transfer(a, v); require(ok);', None),
    'assigned_checked': ('bool ok; ok = token.transfer(a, v); if (!ok) revert();', None),
    'stored_in_asm':    ('bool ok = token.transfer(a, v); assembly { if iszero(ok) { revert(0, 0) } }', None),
    'stored_in_state':  ('flag = token.transfer(a, v);', None),
    'required':         ('require(token.transfer(a, v));', None),
    'negated':          ('if (!token.transfer(a, v)) revert();', None),
    'own_token':        ('Token(address(this)).transfer(a, v);', None),
    'nft':              ('nft.transferFrom(msg.sender, a, v);', None),
    'other_args':       ('game.transfer(a, v, v);', None),
    'balance_required': ('uint b = token.balanceOf(a); token.transfer(a, v); require(token.balanceOf(a) == b + v);', None),
    'balance_credited': ('uint b = token.balanceOf(a); token.transfer(a, v); total += token.balanceOf(a) - b;', None),
    'balance_helper':   ('uint b = balance(); token.transferFrom(a, address(this), v); uint c = balance(); total += c - b;', None),
    'balance_sub':      ('uint b = token.balanceOf(a); token.transfer(a, v); uint c = token.balanceOf(a); total += sub(c, b);', None),
    'balance_same_var': ('uint b = token.balanceOf(a); token.transfer(a, v); b = token.balanceOf(a) - b; total = b;', None),
    'balance_unlinked': ('uint b = token.balanceOf(a); if (v > b) token.transfer(a, b); total = token.balanceOf(a);', BARE),
    'balance_sub256':   ('uint b = token.balanceOf(a); token.transfer(a, v); total += sub256(token.balanceOf(a), b);', None),
    'balance_equals':   ('token.transfer(a, v); require(token.balanceOf(a) == v);', None),
    'balance_equals_var': ('token.transfer(a, v); uint c = token.balanceOf(address(this)); require(v > 0 && c == total);', None),
    'balance_if_zero':  ('token.transferFrom(a, msg.sender, v); if (token.balanceOf(a) == 0) total = v;', None),
    'balance_at_least': ('token.transferFrom(msg.sender, address(this), v); require(token.balanceOf(address(this)) >= v);', None),
    'balance_if_less':  ('token.transferFrom(msg.sender, address(this), v); if (token.balanceOf(address(this)) < v) { revert(); }', None),
    'balance_at_most':  ('token.transfer(a, v); require(total >= token.balanceOf(address(this)));', None),
    'balance_equals_first': ('require(token.balanceOf(a) == v); token.transfer(a, v);', BARE),
    'balance_payer_has': ('token.transfer(a, v); require(token.balanceOf(address(this)) >= v);', BARE),
    'balance_next_send': ('token.transfer(a, v); uint c = token.balanceOf(address(this)); if (c > 0) total = c;', BARE),
    'balance_any':      ('token.transfer(a, v); require(token.balanceOf(a) > 0);', BARE),
    'balance_token2_equals': ('token.transfer(a, v); require(game.balanceOf(a) == v);', BARE),
    'call_then_empty':  ('a.CALL; require(address(this).balance == 0);', None),
    'call_measured':    ('uint b = address(this).balance; a.CALL; total += b - address(this).balance;', None),
    'call_payer_has':   ('a.CALL; require(address(this).balance >= v);', CALL),
    'call_next_share':  ('a.CALL; uint c = address(this).balance; total = c / 2;', CALL),
    'balance_requeried': ('token.transfer(a, v); uint c = token.balanceOf(address(this)); uint d = c - total; token.transfer(msg.sender, d); require(token.balanceOf(address(this)) == total);', BARE),
    'balance_grew':     ('uint b = token.balanceOf(a); token.transfer(a, v); if (token.balanceOf(a) > b) total = v;', None),
    'balance_payer_kept': ('uint b = token.balanceOf(address(this)); token.transfer(a, v); require(token.balanceOf(address(this)) >= b - v);', BARE),
    'balance_payer_income': ('uint b = token.balanceOf(address(this)); token.transfer(a, v); total = token.balanceOf(address(this)) - b;', BARE),
    'balance_got_enough': ('uint b = token.balanceOf(a); token.transfer(a, v); require(token.balanceOf(a) >= b + v);', None),
    'call_payer_kept':  ('uint b = address(this).balance; a.CALL; require(address(this).balance >= b - v);', CALL),
    'call_payer_income': ('uint b = address(this).balance; a.CALL; if (address(this).balance - b > 0) total = v;', CALL),
    'call_payer_same': ('uint b = address(this).balance; a.CALL; if (address(this).balance <= b) revert();', None),
    'call_payer_moved': ('uint b = address(this).balance; a.CALL; require(address(this).balance != b);', None),
    'call_payer_above': ('uint b = address(this).balance; a.CALL; require(address(this).balance >= b);', CALL),
    'call_payer_summed': ('uint b = address(this).balance; a.CALL; require(address(this).balance > b - v);', CALL),
    'call_before_reused': ('uint b = address(this).balance; b = b - v; a.CALL; require(address(this).balance > b);', CALL),
    'stored_in_parens': ('bool ok = token.transfer(a, v); (ok);', UNUSED),
    'parenthesised':    ('(token.transfer(a, v));', BARE),
    'in_conditional':   ('v > 1 ? token.transfer(a, v) : token.transfer(a, 1);', BARE),
    'in_and':           ('v > 1 && token.transfer(a, v);', BARE),
    'left_of_and':      ('token.transfer(a, v) && v > 1;', None),
    'balance_before':   ('require(token.balanceOf(a) >= v); token.transfer(a, v);', BARE),
    'balance_after':    ('token.transfer(a, v); total = token.balanceOf(a);', BARE),
    'balance_of_other': ('uint b = token.balanceOf(msg.sender); token.transfer(a, v); total = token.balanceOf(a) - b;', BARE),
    'balance_of_token2': ('uint b = game.balanceOf(a); token.transfer(a, v); total = game.balanceOf(a) - b;', BARE),
    'send_bare':        ('PAY(a).send(v);', CALL),
    'send_unused':      ('bool ok = PAY(a).send(v);', SUCCESS),
    'send_required':    ('require(PAY(a).send(v));', None),
    'ether_transfer':   ('PAY(a).transfer(v);', None),
    'call_bare':        ('a.CALL;', CALL),
    'call_unused':      ('BOOL = a.CALL;', SUCCESS),
    'call_required':    ('BOOL = a.CALL; require(ok);', None),
    'comment_only':     ('/* token.transfer(a, v); */ v;', None),
}


# A dropped transfer followed by a call that needs the tokens: (body, is the first transfer reported?). IN moves v of `token` here,
# OUT moves v of `token` to the pair.
LATER = {
    'swap':             ('IN token.approve(address(dex), v); dex.swapExact(v, 1, a);', False),
    'swap_local':       ('IN uint x = v - total; dex.swapExact(x, 1, a);', False),
    'swap_measured':    ('IN dex.swapExact(token.balanceOf(address(this)), 1, a);', False),
    'product':          ('token.transferFrom(msg.sender, address(this), v * total); for (uint i = 0; i < total; i++) dex.swapExact(v, 1, a);', False),
    'unwrap':           ('IN token.withdraw(v);', False),
    'in_both_arms':     ('IN if (v > 9) { dex.swapExact(v, 1, a); } else { dex.deposit(v); }', False),
    'nested':           ('if (v > 9) { IN } dex.deposit(v);', False),
    'helper':           ('IN inner(v);', False),
    'helper_measured':  ('IN inner(token.balanceOf(address(this)));', False),
    'checked_forward':  ('IN require(token.transfer(a, v));', False),
    'checked_call':     ('IN BOOL = a.call(data); require(ok);', False),
    'pair_burn':        ('OUT pair.burn(a);', False),
    'pair_cast':        ('address p = address(pair); token.transferFrom(msg.sender, p, v); Pair(p).swap(0, 1, a);', False),
    'pair_given':       ('OUT pair.credit(v);', False),
    'flash_loan':       ('OUT dex.flashLoan(address(pair), v);', False),
    'flash_loan_other': ('OUT dex.flashLoan(a, v);', True),
    'other_order':      ('dex.swapExact(v, 1, a); IN', True),
    'one_arm':          ('IN if (v > 9) dex.swapExact(v, 1, a);', True),
    'other_arm':        ('if (v > 9) { IN } else { dex.deposit(v); }', True),
    'other_amount':     ('IN dex.deposit(total);', True),
    'credits':          ('IN total += v;', True),
    'issues_shares':    ('IN shares.mint(msg.sender, v);', True),
    'approves':         ('IN token.approve(address(dex), v);', True),
    'view_call':        ('IN total = dex.quote(v);', True),
    'unchecked_forward': ('IN token.transfer(a, v);', True),
    'unchecked_call':   ('IN a.call(data);', True),
    'other_token':      ('IN require(shares.transfer(a, v));', True),
    'sent_away':        ('token.transfer(a, v); dex.deposit(v);', True),
    'pair_other':       ('OUT dex.burn(a);', True),
    'helper_unrelated': ('IN inner(total);', True),
}


def later_source(version):
    old = SYNTAX[version] == 'old'
    vis, head = ('public', 'contract') if old else ('external', 'interface')
    view = 'constant' if version == '0.4.12' else 'view'
    fn = lambda sig, more='': 'function %s %s%s;' % (sig, vis, more)
    fns = ['    function t_%s(address a, uint v, bytes memory data) public { %s }' % (n, body.replace('IN', IN).replace('OUT', OUT).replace('BOOL', 'bool ok' if old else '(bool ok, )'))
           for n, (body, _) in LATER.items()]
    if old:
        fns = [f.replace('bytes memory data', 'bytes data') for f in fns]
    b = ' returns (bool)'
    return '\n'.join(['pragma solidity ^%s;' % version,
                      '%s Token { %s }' % (head, ' '.join([fn('transfer(address a, uint v)', b), fn('transferFrom(address a, address b, uint v)', b), fn('approve(address a, uint v)', b),
                                                           fn('mint(address a, uint v)'), fn('withdraw(uint v)'), fn('balanceOf(address a)', ' ' + view + ' returns (uint)')])),
                      '%s Dex { %s }' % (head, ' '.join([fn('swapExact(uint v, uint m, address a)'), fn('deposit(uint v)'), fn('burn(address a)'), fn('flashLoan(address a, uint v)'), fn('quote(uint v)', ' ' + view + ' returns (uint)')])),
                      '%s Pair { %s }' % (head, ' '.join([fn('swap(uint x, uint y, address a)'), fn('burn(address a)'), fn('credit(uint v)')])),
                      'contract C {', '    Token token; Token shares; Dex dex; Pair pair; uint total;',
                      '    function inner(uint x) internal { inner2(x); }', '    function inner2(uint y) internal { dex.deposit(y); }'] + fns + ['}', ''])


def source(version):
    kind = SYNTAX[version]
    pay = 'address' if kind == 'old' else 'address(uint160' if kind == 'mid' else 'payable'
    call = {'old': 'call.value(v)()', 'mid': 'call.value(v)("")', 'new': 'call{value: v}("")'}[kind]
    ret = 'bool ok' if kind == 'old' else '(bool ok, )'
    fns = []
    for name, (body, _) in CASES.items():
        if kind == 'old' and name == 'stored_in_asm':
            body = body.replace('if iszero(ok) { revert(0, 0) }', 'pop(ok)')
        body = body.replace('BOOL', ret).replace('CALL', call)
        body = re.sub(r'PAY\((\w+)\)', lambda m: 'address(uint160(%s))' % m.group(1) if kind == 'mid' else pay + '(' + m.group(1) + ')', body)
        fns.append('    function t_%s(address a, uint v) public { %s }' % (name, body))
    vis = 'external' if kind != 'old' else 'public'
    head = 'interface' if kind != 'old' else 'contract'
    return '\n'.join(['pragma solidity ^%s;' % version, '// é: solc offsets count bytes, not characters',
                      '%s Token { function transfer(address a, uint v) %s returns (bool); function transferFrom(address a, address b, uint v) %s returns (bool); function balanceOf(address a) %s returns (uint); }' % (head, vis, vis, vis),
                      '%s VoidToken { function transfer(address a, uint v) %s; function transferFrom(address a, address b, uint v) %s; }' % (head, vis, vis),
                      '%s Vault { function transfer(address a, uint v) %s; }' % (head, vis),
                      '%s Game { function transfer(address a, uint v, uint w) %s returns (bool); function balanceOf(address a) %s returns (uint); }' % (head, vis, vis),
                      'library L { function lib(Token token, address a, uint v) internal { token.transfer(a, v); } }',
                      'contract C {', '    function balance() internal returns (uint) { return token.balanceOf(address(this)); } function sub(uint x, uint y) internal returns (uint) { return x - y; } function sub256(uint x, uint y) internal returns (uint) { return x - y; }',
                      '    Token token; VoidToken voidToken; Vault vault; Game game; Token nft; bool flag; uint total;'] + fns + ['}', ''])


class Typed(unittest.TestCase):
    def test_every_case_on_every_version(self):
        for version in SYNTAX:
            with self.subTest(version=version):
                if tuple(map(int, version.split('.'))) not in U.installed():
                    self.skipTest('solc %s not in %s' % (version, U.SOLC_DIR))
                src = source(version)
                facts, status = U.analyze({'t.sol': src}, compiler=version)
                self.assertEqual('ok ' + version, status)
                got = {f['function']: f['pid'] for f in facts['t.sol']}
                self.assertEqual({'t_' + k: p for k, (_, p) in CASES.items() if p}, got)
                lines = src.split('\n')
                for f in facts['t.sol']:
                    self.assertIn('function %s(' % f['function'], lines[f['line'] - 1])

    def test_later_call_that_needs_the_tokens(self):
        for version in SYNTAX:
            with self.subTest(version):
                if tuple(map(int, version.split('.'))) not in U.installed():
                    self.skipTest('solc %s not in %s' % (version, U.SOLC_DIR))
                facts, status = U.analyze({'t.sol': later_source(version)}, compiler=version)
                self.assertEqual('ok ' + version, status)
                got = {f['function'] for f in facts['t.sol'] if f['pid'] == BARE}
                self.assertEqual({'t_' + k for k, (_, reported) in LATER.items() if reported}, got)

    def test_payment_inside_a_callback(self):
        if not U.installed():
            self.skipTest('no solc')
        src = """interface T { function transfer(address a, uint v) external returns (bool); }
contract C {
  T t;
  function uniswapV3SwapCallback(uint v) public { pay(v); }
  function uniswapV2Call(uint v) public { t.transfer(msg.sender, v); }
  function pay(uint v) internal { t.transfer(msg.sender, v); }
  function withdraw(uint v) public { t.transfer(msg.sender, v); }
}"""
        facts, status = U.analyze({'t.sol': src})
        self.assertTrue(status.startswith('ok'), status)
        self.assertEqual(['withdraw'], [f['function'] for f in facts['t.sol']])

    def test_try_and_router_swap(self):
        if max(U.installed(), default=(0, 0, 0)) < (0, 6, 0):
            self.skipTest('no solc with try')
        src = """interface T { function transferFrom(address a, address b, uint v) external returns (bool); }
interface D { function deposit(uint v) external; }
interface P { function swap(uint a, uint b, address to, bytes calldata d) external; }
contract C {
  T t; D d;
  function tried(uint v) external { t.transferFrom(msg.sender, address(this), v); try d.deposit(v) {} catch {} }
  function both(uint v) external { t.transferFrom(msg.sender, address(this), v); try d.deposit(v) { d.deposit(v); } catch { revert(); } }
  function pairFor(address a, address b) internal pure returns (address) { return a > b ? a : b; }
  function _swap(uint[] memory amounts, address[] memory path, address to) internal { P(pairFor(path[0], path[1])).swap(amounts[1], 0, to, ""); }
  function router(uint[] memory amounts, address[] memory path, address to) public { T(path[0]).transferFrom(msg.sender, pairFor(path[0], path[1]), amounts[0]); _swap(amounts, path, to); }
}"""
        facts, status = U.analyze({'t.sol': src})
        self.assertTrue(status.startswith('ok'), status)
        self.assertEqual(['tried'], [f['function'] for f in facts['t.sol']])

    def test_v12_faults_that_motivated_this_rule(self):
        fires = lambda name: 'RET_V12_ERC20_BARE' in U.V12.detect('function f(address a, uint v) public { %s }' % CASES[name][0])
        self.assertTrue(fires('void_token'))
        self.assertTrue(fires('vault'))
        self.assertFalse(fires('bare_in_if'))
        self.assertFalse(fires('stored_unused'))

    def test_flag_off_is_v12(self):
        for body, _ in CASES.values():
            code = 'function f(address a, uint v) public { %s }' % body
            self.assertEqual(U.V12.detect(code), U.detect(code, on=False))
        self.assertNotIn('RULES_V13_UR', os.environ)
        self.assertFalse(U.enabled())

    def test_flag_on_abstains_without_types_and_keeps_tod(self):
        code = 'function approve(address s, uint v) public { _approve(msg.sender, s, v); token.transfer(s, v); }'
        self.assertEqual(['TOD_V12_APPROVE_RACE'], U.detect(code, None, on=True))
        self.assertEqual(['RET_V13_ERC20_BARE', 'TOD_V12_APPROVE_RACE'], U.detect(code, [{'pid': BARE}], on=True))

    def test_source_that_does_not_compile_gives_no_facts(self):
        if not U.installed():
            self.skipTest('no solc')
        facts, status = U.analyze({'t.sol': 'contract C { Missing m; }'})
        self.assertIsNone(facts)
        self.assertFalse(status.startswith('ok'))

    def test_binaries_are_keyed_by_the_version_they_report(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(U, 'SOLC_DIR', d):
            path = os.path.join(d, 'solc-v0.5.17')
            with open(path, 'w') as f:
                f.write('#!/bin/sh\necho "Version: 0.5.16+commit.9c3226ce.Linux.g++"\n')
            os.chmod(path, 0o755)
            self.assertEqual({(0, 5, 16): path}, U.installed())
            self.assertEqual([], U.candidate_versions({'a.sol': 'pragma solidity =0.5.17;'}))

    def test_several_spdx_lines_compile(self):
        if max(U.installed(), default=(0, 0, 0)) < (0, 6, 8):
            self.skipTest('no solc that refuses them')
        spdx = '// SPDX-License-Identifier: MIT\n'
        src = spdx + 'interface T { function transfer(address a, uint v) external returns (bool); }\n' + spdx + 'contract C {\n T t;\n function f(address a) external { t.transfer(a, 1); }\n}'
        facts, status = U.analyze({'t.sol': src})
        self.assertTrue(status.startswith('ok'), status)
        self.assertEqual([(BARE, 6)], [(f['pid'], f['line']) for f in facts['t.sol']])

    def test_assembly_that_reads_returndata(self):
        have = [v for v in U.installed() if v >= (0, 4, 22)]
        if not have:
            self.skipTest('no solc with returndata')
        asm = 'assembly { switch returndatasize() case 0 { ok := 1 } default { returndatacopy(0, 0, 32) ok := mload(0) } }'
        src = ('interface T { function transfer(address a, uint v) external returns (bool); }\ncontract C {\n T t;\n function f(address a) external { bool ok; t.transfer(a, 1); %s require(ok); }\n'
               ' function g(address a) external { bool ok; %s t.transfer(a, 1); ok; }\n}') % (asm, asm)
        facts, status = U.analyze({'t.sol': src})
        self.assertTrue(status.startswith('ok'), status)
        self.assertEqual(['g'], [f['function'] for f in facts['t.sol']])

    def test_pragma_ranges(self):
        yes = [('^0.8.0', (0, 8, 28)), ('>=0.4.22 <0.9.0', (0, 5, 17)), ('0.8.28', (0, 8, 28)), ('=0.7.6', (0, 7, 6)), ('0.6.0 - 0.7.6', (0, 7, 1)),
               ('^0.5.0 || ^0.6.0', (0, 6, 12)), ('~0.8.4', (0, 8, 9)), ('>= 0.8', (0, 8, 1)), ('^0.8', (0, 8, 3)), ('*', (0, 8, 1))]
        no = [('^0.8.4', (0, 8, 0)), ('^0.4.18', (0, 5, 17)), ('0.8.17', (0, 8, 28)), ('>=0.6.0 <0.8.0', (0, 8, 0))]
        for spec, v in yes: self.assertTrue(U._satisfies(v, spec), spec)
        for spec, v in no: self.assertFalse(U._satisfies(v, spec), spec)


if __name__ == '__main__':
    unittest.main()
