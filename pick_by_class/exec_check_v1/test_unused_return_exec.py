"""Tests for unused_return_exec.py and forced_evm.py on hand-written contracts.
  SOLC_DIR=~/.solcx python3 test_unused_return_exec.py       (needs solc-v0.4.26, solc-v0.8.28 and pyrevm for the comparison)"""
import os, sys, tempfile, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import forced_evm as E
import unused_return_exec as X
X.load_rules(os.environ.get('RULES_V13_DIR') or os.path.join(X.HERE, '..', 'rules_v13'))

# name: (body, verdict, does nothing read the bool)
CASES = {
    'bare':        ('token.transfer(a, v);', 'IGNORED', True),
    'from':        ('token.transferFrom(msg.sender, a, v);', 'IGNORED', True),
    'behind':      ('require(msg.sender == owner); require(open); token.transfer(a, v);', 'IGNORED', True),
    'unread':      ('bool ok = token.transfer(a, v); ok;', 'IGNORED', True),
    'required':    ('require(token.transfer(a, v));', 'HANDLED', False),
    'branch':      ('if (token.transfer(a, v)) total += v;', 'DIFFERS', False),
    'returned':    ('flag = token.transfer(a, v);', 'DIFFERS', False),
    'balance':     ('uint b = token.balanceOf(a); token.transfer(a, v); require(token.balanceOf(a) == b + v);', 'HANDLED', True),
    'credited':    ('uint b = token.balanceOf(a); token.transfer(a, v); total += token.balanceOf(a) - b;', 'DIFFERS', True),
    'void':        ('voidToken.transfer(a, v);', 'IGNORED', True),
    'helper':      ('require(move(a, v));', 'HANDLED', False),        # the site is in move()
    'unreachable': ('revert(); token.transfer(a, v);', 'INCONCLUSIVE', None),
    'send':        ('PAY(a).send(v);', 'IGNORED', True),
    'send_req':    ('require(PAY(a).send(v));', 'HANDLED', False),
}


def source(version):
    old = version.startswith('0.4')
    vis = 'public' if old else 'external'
    out = ['pragma solidity %s;' % version]
    for name, ret in (('Token', ' returns (bool)'), ('VoidToken', '')):
        out.append('%s %s { function transfer(address a, uint v) %s%s; function transferFrom(address a, address b, uint v) %s%s; function balanceOf(address a) %s returns (uint); }' % (
            'contract' if old else 'interface', name, vis, ret, vis, ret, vis))
    out += ['contract C { Token token; VoidToken voidToken; address owner; bool open; bool flag; uint total;',
            'function move(address a, uint v) internal returns (bool) { return token.transfer(a, v); }']
    for k, (body, _, _) in CASES.items():
        out.append('function t_%s(address a, uint v) public { %s }' % (k, body.replace('PAY', 'address' if old else 'payable')))
    return '\n'.join(out + ['}'])


class Check(unittest.TestCase):
    def test_verdicts(self):
        for version in ('0.4.26', '0.8.28'):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, 'a.sol')
                with open(path, 'w') as f: f.write(source(version))
                rows = X.check_file(path)
                got = {r['function']: (r['res'], r.get('bool_unread')) for r in rows}
                want = {'t_' + k: v[1:] for k, v in CASES.items() if k != 'helper'}
                self.assertEqual(dict(want, move=CASES['helper'][1:]), got)
                self.assertEqual(0, next(r for r in rows if r['function'] == 't_bare')['forced'])
                self.assertGreater(next(r for r in rows if r['function'] == 't_behind')['forced'], 0)

    def test_interpreter_agrees_with_revm(self):
        from pyrevm import EVM, AccountInfo
        src = '''pragma solidity 0.8.28; contract A { mapping(uint => int) m; uint[] xs; event L(uint);
          function f(uint a, int b) public returns (int r, bytes32 h, bytes memory s) { unchecked {
            for (uint i = 0; i < 9; i++) { xs.push(a * i ^ (a >> i)); m[i] = (b - int(a)) / int(i + 1) + int(a) % (b | 1); r += m[i] * int(xs[i] % 97); }
            h = keccak256(abi.encode(xs, r)); s = abi.encodePacked(h, int8(b), uint16(a), a ** 3, addmod(a, a, 13), mulmod(a, a, 17), int(b) >> 3, b < r); } }
          function g(uint a) public pure returns (uint) { require(a > 5, "small"); return a - 6; } }'''
        out, why = X._solc((0, 8, 28), src, False)
        self.assertEqual('ok', why)
        c = out['contracts']['a.sol']['A']['evm']; code = bytes.fromhex(c['deployedBytecode']['object'])
        word = lambda x: (x & E.MASK).to_bytes(32, 'big')
        for sig, args in [('f(uint256,int256)', a) for a in ((7, -3), (2 ** 255 + 9, 5), (0, 0), (12345, -2 ** 200))] + [('g(uint256)', (n,)) for n in (0, 6, 99)]:
            data = bytes.fromhex(c['methodIdentifiers'][sig]) + b''.join(map(word, args))
            evm = EVM(gas_limit=30_000_000); me, it = '0x' + '11' * 20, '0x' + '33' * 20
            evm.insert_account_info(it, AccountInfo(code=code)); evm.insert_account_info(me, AccountInfo(balance=10 ** 20))
            try: want = bytes(evm.message_call(me, it, calldata=data, gas=20_000_000))
            except Exception: want = None
            st, end, _ = E.replay(E.State(X.World({}, 0)), code, data, 0, [])
            self.assertEqual(want, st.effects[-1][1] if end == 'end' else None, (sig, args))


if __name__ == '__main__': unittest.main()
