"""Check UnusedReturn by running each call site twice: once with the call succeeding, once with it failing.

A failing ERC20 call returns false and moves nothing; a failing low-level .call / .send returns success = false.
Everything else (inputs, storage, other calls, forced branches) is the same in both runs.
  IGNORED       both runs finish with the same writes, events, calls and return data: the failure leaves no trace in this function
  HANDLED       the transaction finishes when the call succeeds and reverts when it fails
  DIFFERS       both finish, but do something different afterwards (a branch, a credited balance difference, an event)
  INCONCLUSIVE  the call was not reached, the succeeding run never finished, or only zero amounts were moved
  NOCOMPILE / CONSTRUCTOR   not run
`bool_unread` comes from a third run in which the call returns false although the money moved: true = nothing in the code reads the bool.
So HANDLED or DIFFERS with bool_unread means that only a later balance (or similar) shows the failure.
`forced` counts branches taken against their condition to get there (see forced_evm.py). 0 = reached with plain inputs and uniform storage.

What IGNORED does NOT show: that the token can return false at all (many revert instead), that anyone can make it fail, that the path is
reachable when forced > 0, or that anything is lost. Sites: every call that solc types as in rules_v13 (kind ERC20 / CALL), alerted or
not, plus kind VOID = transfer / transferFrom declared without a return value.

Usage: SOLC_DIR=DIR python3 unused_return_exec.py FILES.txt OUT.jsonl --rules ../rules_v13     (DIR as in ur_typed.py: solc-v0.8.28, ...)
"""
import argparse, collections, json, multiprocessing as mp, os, re, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import forced_evm as E

HERE = os.path.dirname(os.path.abspath(__file__))
TRANSFER, TRANSFER_FROM, BALANCE_OF = bytes.fromhex('a9059cbb'), bytes.fromhex('23b872dd'), bytes.fromhex('70a08231')
# (value of storage never written, size of numeric inputs)
SETUPS = ((0, 1000), (1, 1000), (1000, 1000), (1, 1), (0, 10 ** 18), (1, 10 ** 18), (10 ** 18, 10 ** 18))
U = None


def load_rules(path):
    global U
    sys.path.insert(0, path)
    import ur_typed
    U = ur_typed


# ---- ABI values --------------------------------------------------------------------------------------------------------------------

def encode(params, num, tag):
    """ABI-encode one plain value per parameter: addresses 0x<tag>.., numbers `num`, arrays of length 2."""
    def dynamic(t, comps):
        if t.endswith(']'):
            inner, n = re.fullmatch(r'(.*)\[(\d*)\]', t).groups()
            return n == '' or dynamic(inner, comps)
        return t in ('bytes', 'string') or t == 'tuple' and any(dynamic(c['type'], c.get('components')) for c in comps)

    def one(t, comps):
        count[0] += 1
        if t.endswith(']'):
            inner, n = re.fullmatch(r'(.*)\[(\d*)\]', t).groups()
            k = int(n) if n else 2
            if k > 64: raise ValueError('big array')
            return (b'' if n else w(2)) + many([(inner, comps)] * k)
        if t == 'tuple': return many([(c['type'], c.get('components')) for c in comps])
        if t in ('bytes', 'string'): return w(2) + b'ab'.ljust(32, b'\0')
        if t == 'function': return b'\1' * 24 + bytes(8)
        if t == 'bool': return w(1)
        if t.startswith('address'): return w((tag << 144) + count[0])
        m = re.fullmatch(r'bytes(\d+)', t)
        if m: return b'\1'.ljust(32, b'\0')
        bits = int(re.search(r'\d+', t).group()) if re.search(r'\d+', t) else 8                                             # enum: uint8
        return w(min(num, 18 if bits == 8 and tag == 0xB0 else 1) if bits == 8 else num)

    def many(items):
        head, tail, size = [], b'', sum(32 if dynamic(t, c) else len(one(t, c)) for t, c in items)
        for t, c in items:
            v = one(t, c)
            if dynamic(t, c): head.append(w(size + len(tail))); tail += v
            else: head.append(v)
        return b''.join(head) + tail

    w, count = lambda x: x.to_bytes(32, 'big'), [0]
    return many([(p['type'], p.get('components')) for p in params])


class World:
    """Answers external calls. Tokens keep a ledger, so a transfer that failed is visible to a later balanceOf."""
    def __init__(self, outputs, default, target=(), kind='', rich=False):
        self.outputs, self.default, self.target, self.kind, self.rich = outputs, default, frozenset(target), kind, rich
        self.ledger, self.spent, self.hits, self.moved, self.fails = {}, {}, 0, False, None      # fails: None, 'real' or 'flag'

    def copy(self):
        w = type(self).__new__(type(self)); w.__dict__.update(self.__dict__); w.ledger, w.spent = dict(self.ledger), dict(self.spent)
        return w

    def ether(self, who): return 10 ** 20 - self.spent.get(who, 0) if who == E.SELF else 10 ** 18

    def call(self, pc, to, value, data):
        sel, hit = data[:4], pc in self.target
        self.hits += hit
        fail = hit and self.fails
        note = None if hit else ('call', to, value, data)
        call = hit and self.kind == 'CALL'
        moves = not fail or self.fails == 'flag'
        if call: self.moved = True
        if value and moves: self.spent[E.SELF] = self.spent.get(E.SELF, 0) + value
        arg = lambda i: int.from_bytes(data[4 + 32 * i:36 + 32 * i], 'big')
        if sel == BALANCE_OF and not call and len(data) == 36:
            return True, self.ledger.get((to, arg(0)), 10 ** 24).to_bytes(32, 'big'), None
        if (sel, len(data)) in ((TRANSFER, 68), (TRANSFER_FROM, 100)):
            src, dst, n = (E.SELF, arg(0), arg(1)) if sel == TRANSFER else (arg(0), arg(1), arg(2))
            if hit and n and src != dst: self.moved = True
            for who, d in ((src, -n), (dst, n)) if moves else ():
                self.ledger[to, who] = (self.ledger.get((to, who), 10 ** 24) + d) & E.MASK
            if not call: return True, int(not fail).to_bytes(32, 'big'), note
        if call: return not fail, self.outputs.get(sel, (1).to_bytes(32, 'big')) if self.rich else b'', None      # same data in both runs
        return True, self.outputs.get(sel, (1).to_bytes(32, 'big') * 4), note


# ---- one site ----------------------------------------------------------------------------------------------------------------------

def run_site(code, target, kind, entries, outputs):
    """entries: [(name, calldata builder(num), value)] -> (verdict, detail dict)"""
    reached = weak = False
    for rich, (default, num) in [(x, y) for x in ((False, True) if kind == 'CALL' else (False,)) for y in SETUPS]:
        for name, data, value in entries:
            try: cd = data(num)
            except (ValueError, OverflowError): continue
            at = E.search(E.State(World(outputs, default, target, kind, rich)), code, cd, value, target)
            if not at: continue
            reached = True
            good = E.search(at, code, cd, value)
            if not good: continue
            if not good.world.moved: weak = True; continue
            def rerun(how):
                bad = at.copy(); bad.world.fails = how
                bad, end, diverged = E.replay(bad, code, cd, value, good.path)
                return end, diverged, end == 'end' and not diverged and bad.effects == good.effects
            end, diverged, same = rerun('real')
            forced = [sum(c != t for _, c, t in p) for p in (good.path[:len(at.path)], good.path[len(at.path):])]
            info = dict(entry=name, setup=[default, num], forced=forced[0], forced_after=forced[1], bool_unread=same or rerun('flag')[2])
            if end == 'fail': return ('HANDLED' if diverged else 'INCONCLUSIVE'), info
            return ('IGNORED' if same else 'DIFFERS'), info
    return 'INCONCLUSIVE', dict(why='zero amount' if weak else 'never finished' if reached else 'not reached')


_VOID = {'transfer': re.compile(r'^function \(address,uint256\)(?: payable)? external(?: payable)?$'),
         'transferFrom': re.compile(r'^function \(address,address,uint256\)(?: payable)? external(?: payable)?$')}


def sites(ast, source):
    """Every call of kind ERC20, CALL or VOID in a contract function, with the rule's own answer."""
    raw = source.encode('utf-8', 'replace')
    text = lambda n: raw[int(n['src'].split(':')[0]):sum(map(int, n['src'].split(':')[:2]))].decode('utf-8', 'replace')
    line = lambda n: raw.count(b'\n', 0, int(n['src'].split(':')[0])) + 1
    alerts = {(f['contract'], f['function'], f['line']) for f in U.findings(ast, source)}
    for con in ast.get('nodes', []):
        if con.get('nodeType') != 'ContractDefinition' or con.get('contractKind') != 'contract': continue
        for fn in con.get('nodes', []):
            if fn.get('nodeType') != 'FunctionDefinition' or not fn.get('body'): continue
            label = fn.get('name') or fn.get('kind') or ''
            stmt = {}
            for st in U._walk(fn['body']):
                if st['nodeType'] in ('ExpressionStatement', 'VariableDeclarationStatement'):
                    for n in U._walk(st): stmt[id(n)] = st
            v12 = [p for p in U.V12.detect(text(fn)) if p.startswith('RET_')]
            for call in U._walk(fn['body']):
                kind = U._kind(call, text)
                if not kind and call['nodeType'] == 'FunctionCall' and call.get('kind') == 'functionCall':
                    c = U._callee(call)
                    sig = _VOID.get(c.get('memberName')) if c.get('nodeType') == 'MemberAccess' else None
                    if sig and sig.match((c.get('typeDescriptions') or {}).get('typeString') or ''): kind = 'VOID'
                if not kind: continue
                st = stmt.get(id(call))
                yield dict(kind=kind, contract=con['name'], function=label, line=line(call), src=call['src'], v12=v12,
                           v13=bool(st and kind != 'VOID' and (con['name'], label, line(st)) in alerts), code=text(fn)), con, fn


def _solc(version, src, optimize):
    out = ['abi', 'evm.methodIdentifiers', 'evm.deployedBytecode.object', 'evm.deployedBytecode.sourceMap'] + (
        ['evm.deployedBytecode.immutableReferences'] if version >= (0, 6, 5) else [])
    req = {'language': 'Solidity', 'sources': {'a.sol': {'content': src}},
           'settings': {'optimizer': {'enabled': optimize, 'runs': 1}, 'outputSelection': {'*': {'': ['ast'], '*': out}}}}
    try:
        r = subprocess.run([U.installed()[version], '--standard-json'], input=json.dumps(req).encode('utf-8', 'replace'), capture_output=True, timeout=90)
        out = json.loads(r.stdout.decode('utf-8', 'replace'))
    except (subprocess.TimeoutExpired, ValueError, OSError) as e: return None, type(e).__name__
    errs = [e for e in out.get('errors', []) if e.get('severity') == 'error']
    if errs: return None, (errs[0].get('message') or errs[0].get('type') or '')[:120]
    return out, 'ok'


def _calls_at(code, srcmap, src):
    """pcs of the CALL instructions that the compiler generated for the source range `src`."""
    want, cur, spans = src.split(':'), ['', '', ''], []
    for item in srcmap.split(';'):
        for i, x in enumerate(item.split(':')[:3]):
            if x: cur[i] = x
        spans.append(tuple(cur))
    ins, index = E.decode(code)
    return {pc for pc, i in index.items() if ins[pc][0] == 0xF1 and i < len(spans) and list(spans[i]) == want}


def _names(node): return {n.get('name') or n.get('memberName') for n in U._walk(node) if n['nodeType'] in ('Identifier', 'MemberAccess')}


def _entries(target_fn, chain, built):
    """The function itself if it is callable from outside, else the callable functions of the contract that lead to it (matched by name)."""
    fns = [f for c in chain for f in c.get('nodes', []) if f.get('nodeType') in ('FunctionDefinition', 'ModifierDefinition') and f.get('body')]
    used = {id(f): _names(f) for f in fns}
    seen, order, todo = {id(target_fn)}, [], [target_fn]
    while todo:
        f = todo.pop(0); order.append(f)
        for g in fns:
            if id(g) not in seen and f.get('name') and f['name'] in used[id(g)]: seen.add(id(g)); todo.append(g)
    abi, ids, out = built['abi'], built['evm'].get('methodIdentifiers') or {}, []
    for f in order:
        if f['nodeType'] == 'ModifierDefinition' or f.get('kind') == 'constructor' or f.get('isConstructor') or f.get('visibility') not in ('public', 'external'): continue
        if not f.get('name'):
            for d in (b'', b'\xde\xad\xbe\xef'): out.append((f.get('kind') or 'fallback', lambda num, d=d: d, 1000 if f.get('stateMutability') == 'payable' or f.get('payable') else 0))
            continue
        for a in abi:
            if a.get('type') != 'function' or a['name'] != f['name'] or len(a['inputs']) != len(f['parameters']['parameters']): continue
            canon = lambda p: p['type'].replace('tuple', '(' + ','.join(map(canon, p.get('components') or [])) + ')', 1) if p['type'].startswith('tuple') else p['type']
            sel = ids.get(a['name'] + '(' + ','.join(map(canon, a['inputs'])) + ')')
            if sel: out.append((f['name'], lambda num, a=a, sel=sel: bytes.fromhex(sel) + encode(a['inputs'], num, 0xA0),
                                1000 if a.get('payable') or a.get('stateMutability') == 'payable' else 0))
    return out[:8]


def check_file(path):
    with open(path, errors='replace') as f: src = f.read()
    base = dict(path=path)
    if src.count('SPDX-License-Identifier') > 1:                                # solc >= 0.6.8 refuses flattened files; same length, so same offsets
        src, base['many_spdx'] = src.replace('SPDX-License-Identifier', 'SPDX_License_Identifier'), True
    why, out, version = 'no_solc_for_pragma', None, None
    for version in U.candidate_versions({'a.sol': src}):
        for optimize in (False, True):                                      # the optimizer helps only with "stack too deep"
            out, why = _solc(version, src, optimize)
            if out or 'tack too deep' not in why: break
        if out: break
    if not out: return [dict(base, res='NOCOMPILE', why=why)]
    ast, built = out['sources']['a.sol']['ast'], (out.get('contracts') or {}).get('a.sol', {})
    if not isinstance(ast, dict) or ast.get('nodeType') != 'SourceUnit': return [dict(base, res='NOCOMPILE', why='no_ast')]
    outputs = {}
    for c in built.values():
        ids = c['evm'].get('methodIdentifiers') or {}
        for a in c['abi']:
            if a.get('type') == 'function' and a.get('outputs'):
                for sig, sel in ids.items():
                    if sig.startswith(a['name'] + '(') and (sig.endswith('()')) == (not a['inputs']):
                        try: outputs.setdefault(bytes.fromhex(sel), encode(a['outputs'], 1000, 0xB0))
                        except (ValueError, OverflowError): pass
    cons = [n for n in ast['nodes'] if n.get('nodeType') == 'ContractDefinition']
    by_id, rows = {c['id']: c for c in cons}, []
    for row, con, fn in sites(ast, src):
        row = dict(base, solc='%d.%d.%d' % version, **row)
        rows.append(row)
        if fn.get('kind') == 'constructor' or fn.get('isConstructor') or fn.get('name') == con['name']: row['res'] = 'CONSTRUCTOR'; continue
        users = [con] + [c for c in reversed(cons) if c is not con and con['id'] in c.get('linearizedBaseContracts', [])]
        row.update(res='INCONCLUSIVE', why='no bytecode')
        for user in users[:4]:
            b = built.get(user['name'])
            code = b and b['evm']['deployedBytecode'].get('object')
            if not code: continue
            code = bytearray(bytes.fromhex(re.sub(r'__.{38}', '00' * 20, code)))
            for refs in (b['evm']['deployedBytecode'].get('immutableReferences') or {}).values():
                for r in refs: code[r['start']:r['start'] + r['length']] = ((0xB1 << 144) + 7).to_bytes(32, 'big')[-r['length']:]
            code = bytes(code)
            target = _calls_at(code, b['evm']['deployedBytecode']['sourceMap'], row['src'])
            if not target: row['why'] = 'call not in bytecode'; continue
            chain = [by_id[i] for i in user.get('linearizedBaseContracts', []) if i in by_id]
            res, info = run_site(code, target, row['kind'], _entries(fn, chain, b), outputs)
            row.pop('why', None); row.update(res=res, ran=user['name'], **info)
            if res != 'INCONCLUSIVE': break
    return rows


def _safe(path):
    try: return check_file(path)
    except (KeyError, TypeError, IndexError, RecursionError, AttributeError) as e: return [dict(path=path, res='ERROR', why=repr(e)[:150])]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('files'); ap.add_argument('out'); ap.add_argument('--rules', default=os.path.join(HERE, '..', 'rules_v13'))
    ap.add_argument('--jobs', type=int, default=os.cpu_count()); a = ap.parse_args()
    paths, n = [x for x in open(a.files).read().split('\n') if x], collections.Counter()
    with mp.Pool(a.jobs, load_rules, (os.path.abspath(a.rules),), maxtasksperchild=200) as pool, open(a.out, 'w') as f:
        for rows in pool.imap_unordered(_safe, paths, 4):
            for r in rows:
                f.write(json.dumps(r) + '\n'); n[r.get('kind', '-'), 'alert' if r.get('v13') else 'silent', r['res']] += 1
    for k, v in sorted(n.items()): print(*k, v)


if __name__ == '__main__': main()
