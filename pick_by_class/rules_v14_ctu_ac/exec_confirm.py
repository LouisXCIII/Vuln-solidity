"""exec_confirm.py (2026-12-22) - run the function behind a v14 alert in a local EVM and look for the effect that the alert claims.

A stranger (an address the contract has never seen) calls the function once. The contract has its runtime code, no constructor run, and
chosen storage. CONFIRMED means that the effect below was observed, so no caller check stopped it; NOT_SEEN proves nothing (a sale that
is closed, an argument that does not decode, ...) and must be read by hand. Known blind spot: with empty storage an owner is address 0,
which ecrecover also returns, so a signature check can look open.

  AUTH_WRITE      a storage slot now holds the stranger's address or the address argument, and a second stranger can call again
  SELFDESTRUCT    the contract is gone
  BURN_OTHERS     a balance of the argument address, at least 10**24 before, is lower
  OPEN_MINT       a balance of the argument address or of the stranger is higher, with nothing paid
  SPEND_APPROVAL  the token was asked for transferFrom(argument address, ...) by the contract
  ARB_CALL        the recorder at the target address was called by the contract with the stranger's first four bytes
  ARB_DELEGATECALL  code at the target address wrote to the contract's own storage
  OPEN_SETTER, LONE_SETTER   a storage slot changed
  OPEN_FIXED_MINT the balance of the stranger or of the argument address is higher
  OPEN_APPROVE    the token was asked by the contract to approve the argument address
  OPEN_SEND       the token was asked by the contract to transfer to the argument address or to the stranger
  TX_ORIGIN       a relay called by the stored address passes where a stranger with the same arguments is refused

  pip install pyrevm eth-abi "eth-hash[pycryptodome]"
  SOLC_DIR=DIR python3 -I exec_confirm.py ALERTS.jsonl OUT.jsonl       # rows: {"path", "pid", "contract", "function", "types"}
"""
import itertools
import json
import os
import re
import subprocess
import sys
from multiprocessing import Pool

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import facts  # noqa: E402,F401  (puts rules_v13 on the path)
import ur_typed as U  # noqa: E402

SLOTS, RICH = 60, 10 ** 24
A = lambda n: '0x' + '%040x' % n
STRANGER, SECOND, SELF, OWNER, RELAY = A(0x5757575757), A(0x5858585858), A(0xC0DEC0DE01), A(0x0E0E0E0E0E), A(0x4E1A4E1A01)
ARGS = [A(0xA11CE00001), A(0xB0B0000002), A(0xCAFE000003), A(0xD00D000004)]
RECORDER, WRITER = A(0x4EC04DE401), A(0x3417E401)
MARK = bytes.fromhex('5ca1ab1e') + b'\x11' * 32
# recorder: storage[selector] = first argument word, [selector + 1] = caller, [selector + 2] = second argument word; returns 1
RECORDER_CODE = bytes.fromhex('600435' '60003560e01c' '55' '33' '60003560e01c600101' '55' '602435' '60003560e01c600201' '55' '6001600052' '60206000f3')
WRITER_CODE = bytes.fromhex('6001' '61dead' '55' '00')                       # storage[0xdead] = 1
RELAY_CODE = bytes.fromhex('3660006000' '37' '60006000' '36' '60006000' '73' + SELF[2:] + '5af1' '600052' '60206000f3')     # forward, return success
# what the contract asks of a token, seen from the token
TOKEN_SIDE = {'ACC_V14_SPEND_APPROVAL': (), 'ACC_V15_OPEN_APPROVE': (0x095ea7b3, 0x39509351), 'ACC_V15_OPEN_SEND': (0xa9059cbb,)}
FROM = (0x23b872dd, 0x42842e0e, 0xb88d4fde, 0xf242432a, 0x2eb2c2d6)          # transferFrom and the safeTransferFrom family


def compile_runtime(source, contract):
    for v in U.candidate_versions({'a.sol': source}):
        req = {'language': 'Solidity', 'sources': {'a.sol': {'content': U._SPDX.sub('SPDX-License-Identifier.', source)}},
               'settings': {'outputSelection': {'*': {'*': ['abi', 'evm.deployedBytecode.object', 'evm.methodIdentifiers']}}}}
        try:
            r = subprocess.run([U.installed()[v], '--standard-json'], input=json.dumps(req).encode('utf-8', 'replace'), capture_output=True, timeout=120)
            c = json.loads(r.stdout.decode('utf-8', 'replace'))['contracts']['a.sol'][contract]
        except (subprocess.TimeoutExpired, ValueError, KeyError):
            continue
        code = re.sub(r'__.{36}__|_{2}\$\w{34}\$_{2}', '0' * 40, c['evm']['deployedBytecode']['object'])
        if code:
            return c['abi'], bytes.fromhex(code), c['evm']['methodIdentifiers']
    return None


def value(t, addrs, target, number):
    """One argument of ABI type string t. Addresses are taken in order from addrs (or are the target)."""
    if t['type'].endswith(']'):
        inner = dict(t, type=re.sub(r'\[\d*\]$', '', t['type']))
        size = re.search(r'\[(\d*)\]$', t['type'])[1]
        return [value(inner, addrs, target, number) for _ in range(int(size or 1))]
    k = t['type']
    if k == 'tuple':
        return tuple(value(c, addrs, target, number) for c in t['components'])
    if k == 'address':
        return target or next(addrs)
    if k.startswith(('uint', 'int')):
        return min(number, 1 if re.search(r'int8$', k) else number)
    if k == 'bool':
        return True
    if k == 'bytes':
        return MARK
    if k == 'string':
        return 'mark(address,uint256,bytes)'
    if k.startswith('bytes'):
        n = int(k[5:])
        return (MARK * 2)[:n]
    raise ValueError(k)


def canonical(t):
    m = re.match(r'tuple(.*)$', t['type'])
    return '(%s)%s' % (','.join(canonical(c) for c in t['components']), m[1]) if m else t['type']


def run(source, pid, contract, function, only=None):
    from eth_abi import encode
    from eth_hash.auto import keccak
    from pyrevm import EVM, AccountInfo
    built = compile_runtime(source, contract)
    if built is None:
        return 'NO_BYTECODE', ''
    abi, code, _ = built
    cell = lambda a, s: int.from_bytes(keccak(int(a, 16).to_bytes(32, 'big') + s.to_bytes(32, 'big')), 'big')
    word = lambda a: int(a, 16)
    fns = [f for f in abi if f.get('type') == 'function' and f.get('name') == function and (only is None or [canonical(i) for i in f['inputs']] == only)]
    tried = 0
    for f in fns:
        types = [canonical(i) for i in f['inputs']]
        sel = keccak(('%s(%s)' % (function, ','.join(types))).encode())[:4]
        fills = ['empty', 'owner', 'ones', 'rising', 'falling'] + ['recorder'] * (pid in TOKEN_SIDE)
        if pid == 'ACC_V14_TX_ORIGIN':                                      # the stored address in one slot at a time, also packed behind small values
            fills = ['owner'] + [(s, shift) for s in range(25) for shift in (0, 8, 16)]
        for number, fill, use_target in itertools.product((1000, 1, 0), fills, (False, True)):
            target = {'CTU_V14_ARB_CALL': RECORDER, 'CTU_V14_ARB_DELEGATECALL': WRITER}.get(pid) if use_target else None
            if use_target and target is None:
                continue
            try:
                addrs = itertools.cycle(ARGS)
                data = sel + encode(types, [value(i, addrs, target, number) for i in f['inputs']])
            except Exception as e:                                          # a type that value() does not build
                return 'NO_ARGUMENTS', repr(e)[:100]
            tried += 1

            def world():
                evm = EVM(spec_id='SHANGHAI', gas_limit=30_000_000)
                put = lambda a, c: evm.insert_account_info(a, AccountInfo(balance=10 ** 20, nonce=1, code=c))
                put(SELF, code), put(RECORDER, RECORDER_CODE), put(WRITER, WRITER_CODE), put(RELAY, RELAY_CODE)
                for a in ARGS:
                    put(a, RECORDER_CODE if pid in TOKEN_SIDE else b'')
                [evm.set_balance(a, 10 ** 20) for a in (STRANGER, SECOND, OWNER)]
                for s in range(SLOTS):
                    held = {'owner': word(OWNER), 'recorder': word(RECORDER), 'ones': 1, 'rising': (s + 1) * 10 ** 20,
                            'falling': (SLOTS - s) * 10 ** 20}.get(fill, 0) if isinstance(fill, str) else word(OWNER) << fill[1] if s == fill[0] else 0
                    if held:
                        evm.insert_account_storage(SELF, s, held)
                if pid == 'CTU_V14_ARB_CALL':                                   # the stranger may own tokens; that is no privilege
                    for s in range(SLOTS):
                        evm.insert_account_storage(SELF, cell(STRANGER, s), RICH)
                if pid == 'ACC_V14_BURN_OTHERS':
                    for s in range(SLOTS):
                        for a in ARGS[:2]:
                            evm.insert_account_storage(SELF, cell(a, s), RICH)
                            for b in ARGS[:2]:                                  # allowed[a][b]: b is an argument, not the stranger
                                evm.insert_account_storage(SELF, int.from_bytes(keccak(word(b).to_bytes(32, 'big') + cell(a, s).to_bytes(32, 'big')), 'big'), RICH)
                return evm

            def call(evm, caller, to):
                try:
                    out = evm.message_call(caller=caller, to=to, calldata=data)
                    return bytes(out)
                except Exception:
                    return None

            evm = world()
            before = [evm.storage(SELF, s) for s in range(SLOTS)]
            cells = {(a, s): evm.storage(SELF, cell(a, s)) for a in ARGS + [STRANGER] for s in range(SLOTS)} if 'BURN' in pid or 'MINT' in pid else {}
            if pid == 'ACC_V14_TX_ORIGIN':
                direct = call(evm, STRANGER, RELAY)
                evm = world()
                relayed = call(evm, OWNER, RELAY)
                if relayed and int.from_bytes(relayed[:32], 'big') == 1 and direct is not None and int.from_bytes(direct[:32], 'big') == 0:
                    return 'CONFIRMED', '%s number=%d' % (str(fill).replace(' ', ''), number)
                continue
            if call(evm, STRANGER, SELF) is None:
                continue
            seen = False
            if pid == 'ACC_V14_AUTH_WRITE':
                wanted = [word(STRANGER)] + [word(a) for a in ARGS]
                holds = lambda y, who: any(((y >> sh) & (2 ** 160 - 1)) in who for sh in range(0, 97, 8))
                after = [evm.storage(SELF, s) for s in range(SLOTS)]
                seen = any(x != y and holds(y, wanted) for x, y in zip(before, after))
                if seen:                                                    # not a first-caller-wins initializer: somebody else can do it again
                    seen = call(evm, SECOND, SELF) is not None
            elif pid == 'ACC_V14_SELFDESTRUCT':
                seen = not evm.get_code(SELF) or evm.get_balance(SELF) == 0
            elif pid == 'ACC_V14_BURN_OTHERS':
                seen = any(was == RICH and evm.storage(SELF, cell(*k)) < was for k, was in cells.items())
            elif pid == 'ACC_V14_OPEN_MINT':
                seen = number == 1000 and any(evm.storage(SELF, cell(*k)) >= was + 900 for k, was in cells.items())
            elif pid in ('ACC_V15_OPEN_SETTER', 'ACC_V15_LONE_SETTER'):
                seen = before != [evm.storage(SELF, s) for s in range(SLOTS)]
            elif pid == 'ACC_V15_OPEN_FIXED_MINT':
                seen = any(evm.storage(SELF, cell(*k)) > was for k, was in cells.items())
            elif TOKEN_SIDE.get(pid):
                seen = any(evm.storage(a, k + 1) == word(SELF) and evm.storage(a, k) in map(word, ARGS + [STRANGER]) for a in ARGS + [RECORDER] for k in TOKEN_SIDE[pid])
            elif pid == 'ACC_V14_SPEND_APPROVAL':
                seen = any(evm.storage(a, k + 1) == word(SELF) and evm.storage(a, k) in map(word, ARGS)
                           and evm.storage(a, k + 2) in map(word, ARGS + [STRANGER]) for a in ARGS + [RECORDER] for k in FROM)
            elif pid == 'CTU_V14_ARB_CALL':
                marks = (MARK[:4], keccak(b'mark(address,uint256,bytes)')[:4])
                seen = any(evm.storage(RECORDER, int.from_bytes(m, 'big') + 1) == word(SELF) for m in marks)
            elif pid == 'CTU_V14_ARB_DELEGATECALL':
                seen = evm.storage(SELF, 0xdead) == 1
            if seen:
                return 'CONFIRMED', '%s number=%d' % (str(fill).replace(' ', ''), number)
    return 'NOT_SEEN', '%d runs' % tried


def _row(r):
    try:
        verdict, how = run(open(r['path'], errors='replace').read(), r['pid'], r['contract'], r['function'], r.get('types'))
    except Exception as e:
        verdict, how = 'ERROR', repr(e)[:200]
    return dict(r, verdict=verdict, how=how)


if __name__ == '__main__':
    rows = [json.loads(x) for x in open(sys.argv[1])]
    with Pool(min(4, os.cpu_count() or 1)) as pool, open(sys.argv[2], 'w') as f:
        for r in pool.imap_unordered(_row, rows):
            f.write(json.dumps(r) + '\n')
