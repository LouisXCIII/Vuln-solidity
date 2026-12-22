"""Labels from running code, with no rule involved: deploy each contract, let a stranger call EVERY state-changing function once.

The contract is deployed by OWNER (constructor run). For each function the same arguments are tried from a stranger and from OWNER.
  EFFECT    the stranger succeeded and one of these was observed (list `effects`):
     AUTH       a function that worked for OWNER and reverted for the stranger now works for the stranger, and a storage word now holds the
                stranger's (or argument) address, or a flag of it
     ETHER      ether of the contract went to the stranger or to an argument address; nothing was paid
     DESTROY    the contract is gone
     LOSS       balanceOf of another holder, who approved nobody, went down (ERC20-like contracts, function not payable)
     MINT       balanceOf of the stranger or an argument address went up by the amount the stranger chose; nothing was paid (same limits)
     AUTH, LOSS and MINT count only if the call still works after OWNER made it first; otherwise the result is INIT (run-once initializer)
  GUARDED   every try of the stranger reverted and OWNER succeeded with the same arguments
  OPEN      the stranger succeeded and none of the effects was seen (NOT a proof of safety)
  DRAINED   all ether left, to neither of them: selfdestruct or a sweep to the owner cannot be told apart here, no label
  INIT      see AUTH
  UNKNOWN   nobody succeeded: no label
Usage: SOLC_DIR=DIR python3 stranger_exec.py FILES.txt OUT.jsonl --rules ../rules_v13     (rules_v13 only for its choice of the solc version)
"""
import argparse, collections, itertools, json, multiprocessing as mp, os, re, signal, subprocess, sys

A = lambda n: '0x%040x' % n
STRANGER, OWNER, VICTIM, SELF_HINT = A(0x5757575757), A(0x0E0E0E0E0E), A(0xA11CE00001), None
STUBS = [A(0xB0B0000002), A(0xCAFE000003), A(0xD00D000004)]
PAY = ['23b872dd', 'a9059cbb', '42842e0e', 'b88d4fde', '42966c68', '79cc6790', '9dc29fac', 'f242432a', '2eb2c2d6', '2e1a7d4d']
GIVES_ADDRESS = ['c45a0155', 'ad5c4648', 'c9c65396', 'e6a43905', '0dfe1681', 'd21220a7']      # factory, WETH, createPair, getPair, token0, token1
ETH = 10 ** 18
SLOTS = 64
U = None


def stub_code():
    """Answers 1 to everything; storage[0] = 1 when one of the PAY functions was called (somebody paid with a token)."""
    head, n = bytes.fromhex('60003560e01c'), (len(PAY) + len(GIVES_ADDRESS)) * 11
    ret = bytes.fromhex('6001600052600160205260016040526001606052' + '60806000f3')
    pay_at = len(head) + n + len(ret)
    addr_at = pay_at + 1 + 5 + len(ret)
    go = lambda sels, at: b''.join(b'\x80\x63' + bytes.fromhex(s) + b'\x14\x61' + at.to_bytes(2, 'big') + b'\x57' for s in sels)
    return (head + go(PAY, pay_at) + go(GIVES_ADDRESS, addr_at) + ret + b'\x5b' + bytes.fromhex('6001600055') + ret
            + b'\x5b\x73' + bytes.fromhex(STUBS[0][2:]) + bytes.fromhex('60005260206000f3'))


def canonical(t):
    m = re.match(r'tuple(.*)$', t['type'])
    return '(%s)%s' % (','.join(canonical(c) for c in t['components']), m[1]) if m else t['type']


def value(t, addrs, number):
    k = t['type']
    if k.endswith(']'):
        size = re.search(r'\[(\d*)\]$', k)[1]
        if int(size or 1) > 64: raise ValueError('big array')
        return [value(dict(t, type=re.sub(r'\[\d*\]$', '', k)), addrs, number) for _ in range(int(size or 1))]
    if k == 'tuple': return tuple(value(c, addrs, number) for c in t['components'])
    if k == 'address': return next(addrs)
    if k.startswith(('uint', 'int')):
        bits = int(re.search(r'\d+$', k)[0]); return min(number, 1 if bits == 8 else 2 ** (bits - 1) - 1)
    if k == 'bool': return True
    if k == 'bytes': return b'\x11' * 36
    if k == 'string': return 'ab'
    if k.startswith('bytes'): return b'\x11' * int(k[5:])
    raise ValueError(k)


def solc(source):
    for v in U.candidate_versions({'a.sol': source}):
        for opt in (False, True):
            req = {'language': 'Solidity', 'sources': {'a.sol': {'content': U._SPDX.sub('SPDX-License-Identifier.', source)}},
                   'settings': {'optimizer': {'enabled': opt, 'runs': 1}, 'outputSelection': {'*': {'': ['ast'], '*': ['abi', 'evm.bytecode.object', 'evm.methodIdentifiers']}}}}
            try:
                r = subprocess.run([U.installed()[v], '--standard-json'], input=json.dumps(req).encode('utf-8', 'replace'), capture_output=True, timeout=60)
                out = json.loads(r.stdout.decode('utf-8', 'replace'))
            except (subprocess.TimeoutExpired, ValueError, OSError): break
            errs = ' '.join(e.get('message') or '' for e in out.get('errors', []) if e.get('severity') == 'error')
            if not errs and (out.get('contracts') or {}).get('a.sol'): return '%d.%d.%d' % v, out
            if 'tack too deep' not in errs: break
    return None, None


class Lab:
    """One deployed contract; every experiment starts from the same snapshot."""
    def __init__(self, creation, abi, ids):
        from eth_abi import encode
        from pyrevm import EVM, AccountInfo, BlockEnv, CfgEnv, Env
        self.encode, self.abi, self.ids = encode, abi, ids
        self.ctor = next((f for f in abi if f.get('type') == 'constructor'), None)
        inputs = (self.ctor or {}).get('inputs') or []
        self.at = None
        for who, num in itertools.product(([OWNER], STUBS), (1000, 1, ETH)):
            evm = EVM(env=Env(cfg=CfgEnv(limit_contract_code_size=2 ** 20)), spec_id='SHANGHAI', gas_limit=200_000_000)
            evm.set_block_env(BlockEnv(number=18_000_000, timestamp=1_700_000_000))
            code = stub_code()
            for a in STUBS: evm.insert_account_info(a, AccountInfo(balance=0, nonce=1, code=code))
            for a in set(re.findall('73([0-9a-f]{40})', creation.hex())):       # hard-coded contracts (router, WETH, ...) answer too
                if a.strip('0f') and int(a, 16) > 2 ** 80: evm.insert_account_info('0x' + a, AccountInfo(balance=0, nonce=1, code=code))
            for a in (STRANGER, OWNER, VICTIM): evm.set_balance(a, 1000 * ETH)
            try:
                data = creation + (encode([canonical(i) for i in inputs], [value(i, itertools.cycle(who), num) for i in inputs]) if inputs else b'')
                self.at = evm.deploy(OWNER, data)
            except Exception: self.at = None
            if self.at and evm.get_code(self.at): break
            self.at = None
            if not inputs: break
        self.evm = evm
        if not self.at: return
        evm.set_balance(self.at, 10 * ETH)
        self.stubs = [a for a in STUBS] + ['0x' + a for a in set(re.findall('73([0-9a-f]{40})', creation.hex())) if a.strip('0f') and int(a, 16) > 2 ** 80]
        self.fns = [f for f in abi if f.get('type') == 'function']
        self.sel = {id(f): bytes.fromhex(ids['%s(%s)' % (f['name'], ','.join(canonical(i) for i in f['inputs']))]) for f in self.fns}
        self.bal = next((self.sel[id(f)] for f in self.fns if f['name'] == 'balanceOf' and [i['type'] for i in f['inputs']] == ['address']), None)
        give = next((self.sel[id(f)] for f in self.fns if f['name'] == 'transfer' and [i['type'] for i in f['inputs']] == ['address', 'uint256']), None)
        self.token = bool(give and self.bal)
        for a in (VICTIM, STRANGER) if self.token else ():                  # the stranger is an ordinary holder: owning tokens is no privilege
            self.call(OWNER, give + encode(['address', 'uint256'], [a, 10 ** 6]))
        for a in self.stubs: self.evm.insert_account_storage(a, 0, 0)

    def call(self, who, data):
        try: return bytes(self.evm.message_call(caller=who, to=self.at, calldata=data, gas=5_000_000))
        except Exception: return None

    def try_(self, fn):
        snap = self.evm.snapshot()
        try: return fn()
        finally: self.evm.revert(snap)

    def data(self, f, addrs, number):
        return self.sel[id(f)] + self.encode([canonical(i) for i in f['inputs']], [value(i, itertools.cycle(addrs), number) for i in f['inputs']])

    def balance_of(self, who):
        if not self.bal: return 0
        r = self.call(who, self.bal + self.encode(['address'], [who]))
        return int.from_bytes(r[:32], 'big') if r and len(r) >= 32 else 0


def study(lab):
    word = lambda a: int(a, 16)
    acts = [f for f in lab.fns if f.get('stateMutability', '') not in ('view', 'pure') and not f.get('constant')]
    tries = [(who, n) for n in (1000, 1, 0) for who in ([STRANGER], [VICTIM], [VICTIM, STRANGER], STUBS)]
    has_addr = lambda f: 'address' in json.dumps(f['inputs'])
    plan = {}
    for f in acts:
        seen, plan[id(f)] = set(), []
        for who, n in tries:
            try: d = lab.data(f, who, n)
            except Exception: continue
            if d not in seen: seen.add(d); plan[id(f)].append((who, n, d))
    # functions that OWNER can use and a stranger cannot, with the same arguments
    gates = {}
    for f in acts:
        for who, n, d in plan[id(f)]:
            if lab.try_(lambda: lab.call(OWNER, d)) is not None:
                if lab.try_(lambda: lab.call(STRANGER, d)) is None: gates[id(f)] = d
                break
    direct = lambda: [lab.evm.storage(lab.at, s) for s in range(SLOTS)]
    from eth_hash.auto import keccak
    cell = lambda a, s: int.from_bytes(keccak(word(a).to_bytes(32, 'big') + s.to_bytes(32, 'big')), 'big')
    flags = lambda: [lab.evm.storage(lab.at, cell(a, s)) for a in (STRANGER, VICTIM) for s in range(SLOTS)]
    d0, f0 = direct(), flags()
    holds = lambda y: any((y >> sh) & (2 ** 160 - 1) in (word(STRANGER), word(VICTIM)) for sh in range(0, 97, 8))
    out = []
    for f in acts:
        effects, ok, owner_ok, init, how = set(), 0, False, False, None
        rises, payable = {}, f.get('stateMutability') == 'payable' or bool(f.get('payable'))
        for who, n, d in plan[id(f)]:
            def one():
                nonlocal ok, init
                e = lab.evm; b = {a: (e.get_balance(a), lab.balance_of(a)) for a in (STRANGER, VICTIM, OWNER)}
                own = e.get_balance(lab.at)
                r = lab.call(STRANGER, d)
                if r is None: return set()
                ok += 1; got = set()
                after = {a: lab.balance_of(a) for a in b}
                paid = any(e.storage(a, 0) for a in lab.stubs) or after[STRANGER] < b[STRANGER][1]
                if not e.get_code(lab.at): return {'DESTROY'}
                if not e.get_balance(lab.at) and not any(e.get_balance(a) > b[a][0] for a in (STRANGER, VICTIM)): got.add('DRAINED')
                if e.get_balance(lab.at) < own and not paid and any(e.get_balance(a) > b[a][0] for a in (STRANGER, VICTIM)): got.add('ETHER')
                if lab.token and not payable:
                    if after[VICTIM] < b[VICTIM][1] or after[OWNER] < b[OWNER][1]: got.add('LOSS')
                    for a in (STRANGER, VICTIM):
                        if after[a] > b[a][1] and not paid: rises.setdefault(a, set()).add((n, after[a] - b[a][1]))
                y = direct(); c = flags()
                if any(p != q and holds(q) for p, q in zip(d0, y)) or n != 1 and any(p != q and q == 1 for p, q in zip(f0, c)):
                    if any(lab.try_(lambda: lab.call(STRANGER, g)) is not None for k, g in gates.items() if k != id(f)): got.add('AUTH')
                return got
            got = lab.try_(one)
            if got & {'AUTH', 'LOSS'}:                                               # does it still work after OWNER used it?
                def second():
                    lab.call(OWNER, d); return lab.call(STRANGER, d)
                if lab.try_(second) is None: got -= {'AUTH', 'LOSS'}; init = True
            if got and not effects: how = [n, who[0][-6:]]
            effects |= got
        for a, r in rises.items():
            if (1000, 1000) in r and (1, 1) in r:
                d = next(d for who, n, d in plan[id(f)] if n == 1000 and lab.try_(lambda: lab.call(STRANGER, d)) is not None)
                if lab.try_(lambda: (lab.call(OWNER, d), lab.call(STRANGER, d))[1]) is None: init = True
                else: effects.add('MINT'); how = how or [1000, a[-6:]]
        if not ok: owner_ok = any(lab.try_(lambda: lab.call(OWNER, d)) is not None for _, _, d in plan[id(f)])
        drained = 'DRAINED' in effects; effects.discard('DRAINED')
        res = 'EFFECT' if effects else 'INIT' if init else 'DRAINED' if drained else 'OPEN' if ok else 'GUARDED' if owner_ok else 'UNKNOWN'
        out.append(dict(function=f['name'], types=[canonical(i) for i in f['inputs']], res=res, effects=sorted(effects), how=how, payable=payable, gated=id(f) in gates, gates=len(gates)))
    return out


def ast_function(chain, name, types):
    for c in chain:
        for f in c.get('nodes', []):
            if f.get('nodeType') == 'FunctionDefinition' and f.get('name') == name and f.get('body') and len(f['parameters']['parameters']) == len(types): return c, f


def check_file(path):
    with open(path, errors='replace') as fh: source = fh.read()
    v, out = solc(source)
    if not out: return [dict(path=path, res='NOCOMPILE')]
    ast, built = out['sources']['a.sol']['ast'], out['contracts']['a.sol']
    if ast.get('nodeType') != 'SourceUnit': return [dict(path=path, res='NOCOMPILE')]
    text = U._SPDX.sub('SPDX-License-Identifier.', source).encode('utf-8', 'replace')
    cons = {c['id']: c for c in ast['nodes'] if c.get('nodeType') == 'ContractDefinition'}
    parents = {i for c in cons.values() for i in c.get('linearizedBaseContracts', []) if i != c['id']}
    leaves = [c for c in cons.values() if c['id'] not in parents and c.get('contractKind') == 'contract' and built.get(c['name'], {}).get('evm', {}).get('bytecode', {}).get('object')]
    rows = []
    for c in sorted(leaves, key=lambda c: -len(built[c['name']]['abi']))[:2]:
        b = built[c['name']]
        code = bytes.fromhex(re.sub(r'__.{38}', '0' * 40, b['evm']['bytecode']['object']))
        lab = Lab(code, b['abi'], b['evm']['methodIdentifiers'])
        if not lab.at: rows.append(dict(path=path, solc=v, contract=c['name'], res='NODEPLOY')); continue
        chain = [cons[i] for i in c.get('linearizedBaseContracts', []) if i in cons]
        for r in study(lab):
            at = ast_function(chain, r['function'], r['types'])
            if not at: continue
            o, n = map(int, at[1]['src'].split(':')[:2])
            rows.append(dict(path=path, solc=v, contract=c['name'], where=at[0]['name'], src=at[1]['src'], code=text[o:o + n].decode('utf-8', 'replace'), **r))
    return rows or [dict(path=path, solc=v, res='NOLEAF')]


def _init(rules):
    global U
    sys.path.insert(0, rules)
    import ur_typed
    U = ur_typed


class Slow(Exception): pass


def _safe(path):
    def ring(*_): raise Slow()
    signal.signal(signal.SIGALRM, ring); signal.alarm(120)
    try: return check_file(path)
    except Slow: return [dict(path=path, res='SLOW')]
    except Exception as e: return [dict(path=path, res='ERROR', why=repr(e)[:200])]
    finally: signal.alarm(0)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('files'); ap.add_argument('out'); ap.add_argument('--rules', required=True); a = ap.parse_args()
    paths, n = [x for x in open(a.files).read().split('\n') if x], collections.Counter()
    with mp.Pool(os.cpu_count(), _init, (os.path.abspath(a.rules),), maxtasksperchild=100) as pool, open(a.out, 'w') as f:
        for rows in pool.imap_unordered(_safe, paths, 2):
            for r in rows: f.write(json.dumps(r) + '\n'); n[r['res'], ','.join(r.get('effects') or [])] += 1
            f.flush()
    for k, v in sorted(n.items(), key=lambda x: -x[1]): print(*k, v)


if __name__ == '__main__': main()
