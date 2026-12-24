"""Rows for signature learning whose labels come from RUNNING the code, not from a rule or a rater.

Input: folder of packages {name, version, deps, sol: {path: source}} (.json.gz). Output: one JSON line per row
{class_id, label, res, family, path, contract, function, line, atoms_typed, atoms_token, rule (what the hand-written rule says)}.

  UnusedReturn   one row per external call that returns a bool. unused_return_exec.py runs it once succeeding, once failing.
                 1 = IGNORED (the failure leaves no trace). 0 = HANDLED, or DIFFERS and the code reads the bool. Else no row.
  TOD            one row per approve(address,uint256). approve(S,5); approve(S,7). 1 = RACE, 0 = GUARDED / OTHER.
  AccessControl  one row per function that writes an address into a plain storage slot. 1 = a stranger's call puts the stranger or an
                 argument there and a second stranger can do it again. 0 = the stored owner can, the stranger cannot (same storage).
                 Nobody can: no row. It says "anyone may overwrite this address", not "money is lost".
  Reentrancy     one row per function during which an outsider's contract gets control (ether, a token hook, a receiver hook).
                 1 = calling it again from inside pays or credits the outsider more than calling it twice in a row. 0 = it does not.
  CallToUnknown  one row per function with an address and a bytes / selector argument. 1 = a stranger makes the contract call an address of
                 their choice with a selector of their choice. 0 = the stored owner can, the stranger cannot.
usage: label_by_running.py PACKAGES OUT.jsonl --solc DIR --wrapper solc/wrapper.js --exec DIR (unused_return_exec, forced_evm, approve_race_exec,
       ur_typed) --shard I N
"""
import argparse, collections, glob, gzip, hashlib, itertools, json, os, posixpath, re, signal, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [os.path.dirname(HERE), os.path.dirname(os.path.dirname(HERE))]
import atoms as T
from learned_signature_v2 import guard_atoms as G

SKIP = re.compile(r'(^|/)(test|tests|mocks?|interfaces?|node_modules|forge-std|scripts?|echidna|certora|examples?)/|\.t\.sol$|\.s\.sol$|(^|/)\w*(Mock|Test|Harness)\w*\.sol$', re.I)
COMMENT = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|(//[^\n]*|/\*(?s:.*?)\*/)')
strip = lambda t: COMMENT.sub(lambda m: re.sub(r'[^\n]', ' ', m[0]) if m[1] else m[0], t)
IMPORT = re.compile(r'\bimport\s+(?:[^;"\']*?\bfrom\s+)?["\']([^"\']+)["\']')
LIB = re.compile(r'openzeppelin|zeppelin-solidity|solmate|solady|uniswap|chainlink', re.I)
TOK = re.compile(r'"[^"\n]*"|\'[^\'\n]*\'|[A-Za-z_$][\w$]*|0x[0-9a-fA-F]+|\d[\d_.e]*|[-+*/%&|^=<>!]=?|\S')
KW = set('function returns return if else for while do require assert revert public external internal private view pure payable constant modifier mapping address uint uint256 '
         'bool bytes bytes32 string memory storage calldata msg sender value call send transfer transferFrom approve delegatecall emit new delete true false this tx origin block timestamp try catch unchecked assembly'.split())


# ---- packages ----------------------------------------------------------------------------------------------------------------------
class Pool:
    def __init__(self, folder):
        self.index, self.cache = {}, {}
        for f in glob.glob(folder + '/*.json.gz'):
            from urllib.parse import unquote
            name, v = os.path.basename(f)[:-8].rsplit('@', 1); self.index.setdefault(unquote(name), {})[v] = f

    def load(self, f):
        if f not in self.cache:
            if len(self.cache) > 60: self.cache.pop(next(iter(self.cache)))
            self.cache[f] = json.load(gzip.open(f, 'rt'))
        return self.cache[f]

    def dep(self, name, spec):
        have = self.index.get(name)
        if not have: return None
        num = lambda v: tuple(int(x) for x in re.findall(r'\d+', v)[:3])
        want = num(spec or '')
        same = [v for v in have if want and num(v)[:1] == want[:1] and num(v) >= want] or [v for v in have if want and num(v)[:1] == want[:1]]
        return self.load(have[max(same or have, key=num)])

    def resolve(self, pkg, path, target):
        """-> (package, path) of an import, or None"""
        if target.startswith('.'):
            p = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
            return (pkg, p) if p in pkg['sol'] else None
        m = re.match(r'(@[^/]+/[^/]+|[^@/][^/]*)/(.+)', target)
        if m:
            other = pkg if m[1] == pkg['name'] else self.dep(m[1], (pkg.get('deps') or {}).get(m[1]))
            if other and m[2] in other['sol']: return other, m[2]
        for p in (target, 'contracts/' + target, 'src/' + target):
            if p in pkg['sol']: return pkg, p
        tail = [p for p in pkg['sol'] if p.endswith('/' + target)]
        return (pkg, tail[0]) if len(tail) == 1 else None

    def closure(self, pkg, path):
        key = lambda g, p: '%s@%s/%s' % (g['name'], g['version'], p)
        out, remap, todo = {}, {}, [(pkg, path)]
        while todo:
            g, p = todo.pop(); k = key(g, p)
            if k in out: continue
            src = g['sol'][p]; code = strip(src); out[k] = None
            def sub(m):
                hit = self.resolve(g, p, m.group(1))
                if not hit: raise LookupError(m.group(1))
                todo.append(hit); return m.group(0).replace(m.group(1), key(*hit))
            out[k] = IMPORT.sub(sub, code)
            if len(out) > 250: raise LookupError('too many files')
        return key(pkg, path), out


# ---- compiling ---------------------------------------------------------------------------------------------------------------------
class Solc:
    def __init__(self, wrapper, folder):
        self.args, self.p, self.n = ['node', '--max-old-space-size=3000', os.path.join(HERE, 'solc_worker.js'), wrapper, folder], None, 0
        self.versions = sorted(tuple(map(int, re.findall(r'\d+', f))) for f in os.listdir(folder) if f.startswith('soljson-'))

    def run(self, v, inp):
        if self.p is None or self.n > 60: self.close(); self.p = subprocess.Popen(self.args, stdin=subprocess.PIPE, stdout=subprocess.PIPE); self.n = 0
        self.n += 1
        try:
            self.p.stdin.write((json.dumps(dict(v='%d.%d.%d' % v, input=inp)) + '\n').encode()); self.p.stdin.flush()
            return json.loads(self.p.stdout.readline())
        except BaseException: self.close(); raise

    def close(self):
        if self.p: self.p.kill(); self.p.wait(); self.p = None

    def compile(self, U, main, sources):
        specs = [s for t in sources.values() for s in re.findall(r'\bpragma\s+solidity\s+([^;]+);', t)]
        ok = [v for v in self.versions if all(U._satisfies(v, s) for s in specs)]
        ok = [v for v in ok if v <= (0, 8, 28)] or ok
        if not ok:
            m = re.search(r'0\.(\d+)\.(\d+)', ' '.join(re.findall(r'\bpragma\s+solidity\s+([^;]+);', sources[main])))
            same = [v for v in self.versions if m and v[1] == int(m[1])]
            ok = [v for v in same if v[2] >= int(m[2])][:1] or same[-1:]
        if not ok: return None, 'no version', None
        blank = lambda t: re.sub(r'\bpragma\s+solidity\s+[^;]+;', lambda m: ' ' * len(m[0]), t)
        src = {k: {'content': blank(t)} for k, t in sources.items()}
        why = ''
        for v in dict.fromkeys((ok[-1], ok[0])):
            evms = ['paris', 'cancun'] if v >= (0, 8, 24) else ['paris'] if v >= (0, 8, 18) else [None]
            for evm in evms:
                out = ['abi', 'evm.methodIdentifiers', 'evm.deployedBytecode.object', 'evm.deployedBytecode.sourceMap'] + (['evm.deployedBytecode.immutableReferences'] if v >= (0, 6, 5) else [])
                r = self.run(v, {'language': 'Solidity', 'sources': src, 'settings': dict({'optimizer': {'enabled': False}, 'outputSelection': {'*': {'': ['ast']}, main: {'': ['ast'], '*': out}}},
                                                                                        **({'evmVersion': evm} if evm else {}))})
                errs = [e for e in r.get('errors', []) if e.get('severity') == 'error']
                if not errs: return r, 'ok', v
                why = (errs[0].get('message') or '')[:100]
        return None, why, None


# ---- features of the text baseline (the atoms of build_signature_rows_v1, on the function's own tokens) ------------------------------
def token_atoms(code):
    import builder_atoms
    return builder_atoms.atoms(TOK.findall(code))


def abstract(code):
    names = {}
    return hashlib.sha256(' '.join(t if t in KW or not re.match(r'[A-Za-z_$"\']', t) else 'n%d' % names.setdefault(t, len(names)) for t in TOK.findall(code)).encode()).hexdigest()[:24]


# ---- AccessControl: a stranger against the stored owner ----------------------------------------------------------------------------
SLOTS, AD = 40, lambda n: '0x%040x' % n
STRANGER, SECOND, SELF, OWNER = AD(0x5757575757), AD(0x5858585858), AD(0xC0DEC0DE01), AD(0x0E0E0E0E0E)
ARGS = [AD(0xA11CE00001), AD(0xB0B0000002), AD(0xCAFE000003), AD(0xD00D000004)]
OZ5_OWNABLE = 0x9016d09d72d40fdae2fd8ceac6b6234c7706214fd39c1cd1e609a0528c199300


def run_access(code, types_abi, selector):
    import exec_confirm_value as X
    from eth_abi import encode
    from pyrevm import EVM, AccountInfo
    word, wanted_args = lambda a: int(a, 16), [int(a, 16) for a in ARGS]
    refused = False
    for number, fill in itertools.product((1000, 1), ('empty', 'ones', 'owner')):
        addrs = itertools.cycle(ARGS)
        data = selector + encode([X.canonical(i) for i in types_abi], [X.value(i, addrs, None, number) for i in types_abi])

        def world():
            evm = EVM(spec_id='CANCUN', gas_limit=30_000_000)
            evm.insert_account_info(SELF, AccountInfo(balance=10 ** 20, nonce=1, code=code))
            for a in ARGS: evm.insert_account_info(a, AccountInfo(balance=10 ** 18, nonce=1, code=bytes.fromhex('600160005260206000f3')))      # returns 1
            for a in (STRANGER, SECOND, OWNER): evm.set_balance(a, 10 ** 20)
            for s in list(range(SLOTS)) + [OZ5_OWNABLE]:
                held = {'owner': word(OWNER), 'ones': 1}.get(fill, 0)
                if held: evm.insert_account_storage(SELF, s, held)
            return evm

        def call(evm, who):
            try: evm.message_call(caller=who, to=SELF, calldata=data, gas=5_000_000); return True
            except Exception: return False

        def took(evm, before, who):
            now = [evm.storage(SELF, s) for s in range(SLOTS)]
            return any(x != y and any((y >> sh) & (2 ** 160 - 1) in [word(who)] + wanted_args for sh in range(0, 97, 8)) for x, y in zip(before, now))

        evm = world(); before = [evm.storage(SELF, s) for s in range(SLOTS)]
        if call(evm, STRANGER):
            if took(evm, before, STRANGER) and call(evm, SECOND): return 1, 'OPEN fill=%s' % fill
        elif fill == 'owner':
            evm = world()
            if call(evm, OWNER) and took(evm, before, OWNER): refused = True
    return (0, 'GUARDED') if refused else (None, 'UNDECIDED')


RECORDER = AD(0x4EC04DE401)
# storage[selector] = 1; returns 1
RECORDER_CODE = bytes.fromhex('600160003560e01c55' '600160005260206000f3')


def run_unknown_call(code, types_abi, selector):
    import exec_confirm_value as X
    from eth_abi import encode
    from pyrevm import EVM, AccountInfo
    mark, refused = int.from_bytes(X.MARK[:4], 'big'), False
    for number, fill, who in itertools.product((1000, 0), ('empty', 'ones', 'owner'), (STRANGER, OWNER)):
        if who == OWNER and fill != 'owner': continue
        data = selector + encode([X.canonical(i) for i in types_abi], [X.value(i, None, RECORDER, number) for i in types_abi])
        evm = EVM(spec_id='CANCUN', gas_limit=30_000_000)
        evm.insert_account_info(SELF, AccountInfo(balance=10 ** 20, nonce=1, code=code)); evm.insert_account_info(RECORDER, AccountInfo(balance=0, nonce=1, code=RECORDER_CODE))
        evm.set_balance(who, 10 ** 20)
        for s in list(range(SLOTS)) + [OZ5_OWNABLE]:
            held = {'owner': int(OWNER, 16), 'ones': 1}.get(fill, 0)
            if held: evm.insert_account_storage(SELF, s, held)
        try: evm.message_call(caller=who, to=SELF, calldata=data, gas=5_000_000)
        except Exception: continue
        if evm.storage(RECORDER, mark):
            if who == STRANGER: return 1, 'ARBITRARY_CALL fill=%s' % fill
            refused = True
    return (0, 'GUARDED') if refused else (None, 'UNDECIDED')


ACTORS = json.load(open(os.path.join(HERE, 'actors.json')))
ATTACKER, DRIVER, COIN = AD(0xA77AC4E401), AD(0xD41FE401), AD(0xC014C014C014)


def _reads(run):
    """Storage keys that SELF reads (call depth 2) in order, from the EVM's own trace, which pyrevm prints on fd 1."""
    import tempfile
    with tempfile.TemporaryFile() as f:
        sys.stdout.flush(); old = os.dup(1); os.dup2(f.fileno(), 1)
        try: run()
        except Exception: pass
        finally: os.dup2(old, 1); os.close(old)
        f.seek(0)
        return [int(m[1], 16) for l in f if b'"opName":"SLOAD"' in l and b'"depth":2,' in l for m in [re.search(rb'"(0x[0-9a-f]+)"\],', l)] if m]


def _repair(play, values, steps=14, seconds=2):
    """Storage under which one call reaches the outsider: while it does not, give the slot read last another value (then the one before)."""
    tried, now, end = collections.defaultdict(int), {}, time.monotonic() + seconds
    for _ in range(steps):
        if time.monotonic() > end: return None
        reads, control = play(1, 0, tuple(now.items()), True)
        if control: return tuple(now.items())
        for key in reversed(list(dict.fromkeys(reads))):
            if tried[key] < len(values): now[key] = values[tried[key]]; tried[key] += 1; break
        else: return None
    return None


def run_reentrancy(code, types_abi, selector, payable, repair=False):
    """Outside profit of `enter once more from inside` against `call twice in a row`, over a few storages. -> (label, how)"""
    import exec_confirm_value as X
    from eth_abi import encode
    from eth_hash.auto import keccak
    from pyrevm import EVM, AccountInfo
    word = lambda a: int(a, 16)
    cell = lambda a, s: int.from_bytes(keccak(a.to_bytes(32, 'big') + s.to_bytes(32, 'big')), 'big')
    control = False
    for number, fill, target, hook in itertools.product(*(((1000,), (0,), (ATTACKER, COIN), (1,)) if repair else ((1000, 1), (0, 1, word(COIN)), (ATTACKER, COIN), (0, 1)))):
        if target == COIN and not any('address' in X.canonical(i) for i in types_abi): continue
        data = selector + encode([X.canonical(i) for i in types_abi], [X.value(i, None, target, number) for i in types_abi])
        value = 1000 if payable else 0

        def play(rows, again, extra=(), trace=False):
            evm = EVM(spec_id='CANCUN', gas_limit=60_000_000, tracing=trace)
            put = lambda a, c, b: evm.insert_account_info(a, AccountInfo(balance=b, nonce=1, code=c))
            put(SELF, code, 10 ** 20); put(ATTACKER, bytes.fromhex(ACTORS['Attacker']), 10 ** 20); put(COIN, bytes.fromhex(ACTORS['Token']), 0); evm.set_balance(DRIVER, 10 ** 20)
            store = lambda a, s, v: evm.insert_account_storage(a, s, v) if v else None
            store(ATTACKER, 0, again); store(ATTACKER, 1, word(SELF)); store(ATTACKER, 2, value); store(ATTACKER, 4, len(data)); store(COIN, 0, hook)
            for i in range(0, len(data), 32): store(ATTACKER, 100 + i // 32, int.from_bytes(data[i:i + 32].ljust(32, b'\0'), 'big'))
            for s in range(SLOTS): store(SELF, s, fill); store(SELF, cell(word(ATTACKER), s), number)
            for s, v in extra: evm.insert_account_storage(SELF, s, v)
            run = lambda: evm.message_call(caller=DRIVER, to=ATTACKER, calldata=rows.to_bytes(32, 'big'), gas=700_000 if trace else 20_000_000)
            if trace: return _reads(run), evm.storage(ATTACKER, 3)
            try: run()
            except Exception: return None
            watch = [cell(word(ATTACKER), s) for s in range(SLOTS)] + [s for s, _ in extra]
            gain = [evm.get_balance(ATTACKER), evm.storage(COIN, word(ATTACKER))] + [evm.storage(SELF, s) for s in watch]
            return gain, evm.storage(ATTACKER, 3), evm.storage(ATTACKER, 5)
        extra = ()
        if repair:
            extra = _repair(play, (1, number, 10 ** 18, word(COIN), 1 << 40, 0))
            if extra is None: continue
        once = play(1, 0, extra)
        if not once or not once[1]: continue                    # reverted, or the outsider never got control
        control = True
        nested, twice = play(1, 1, extra), play(2, 0, extra)
        if not nested or not twice or not nested[2]: continue        # a refused second entry pays once, not twice: that is no gain
        up = [k for k, (a, b) in enumerate(zip(nested[0], twice[0])) if b < a < 1 << 200 and k < 2 + SLOTS]
        if up: return 1, ('ETHER' if up[0] == 0 else 'TOKEN' if up[0] == 1 else 'CREDIT') + (' hook' if hook else '')
    return (0, 'NO_GAIN') if control else (None, 'NO_CONTROL')


def _reentrancy(*job):
    got = run_reentrancy(*job)
    if got[0] is None and REPAIR:
        got = run_reentrancy(*job, repair=True); got = got[0], got[1] + ' repaired'
    return got


# ---- one file ----------------------------------------------------------------------------------------------------------------------
class Timeout(BaseException): """Not an Exception, so that no `except Exception` on the way swallows it."""
def _alarm(*_): raise Timeout()


def rows_of(X, R, main, sources, r):
    U = X.U
    asts = [s['ast'] for s in r['sources'].values() if s.get('ast')]
    world, ast, src = T.World(asts), r['sources'][main]['ast'], sources[main]
    raw = src.encode('utf-8', 'replace'); built = (r.get('contracts') or {}).get(main, {})
    text = lambda n: raw[T.pos(n)[0]:T.pos(n)[1]].decode('utf-8', 'replace')
    line = lambda n: raw.count(b'\n', 0, T.pos(n)[0]) + 1
    cons = [c for a in asts for c in a.get('nodes', []) if c.get('nodeType') == 'ContractDefinition']
    main_cons = [c for c in ast['nodes'] if c.get('nodeType') == 'ContractDefinition' and c.get('contractKind') == 'contract']
    by_id = {c['id']: c for c in cons}

    def _code(b, fill):
        code = bytearray(bytes.fromhex(re.sub(r'__.{38}', '00' * 20, b['evm']['deployedBytecode'].get('object') or '')))
        for refs in (b['evm']['deployedBytecode'].get('immutableReferences') or {}).values():
            for x in refs: code[x['start']:x['start'] + x['length']] = fill.to_bytes(32, 'big')[-x['length']:]
        return bytes(code)

    base = lambda con, fn, n: dict(contract=con['name'], function=fn.get('name') or fn.get('kind') or '', line=line(n), fn_hash=abstract(text(fn)), atoms_token=sorted(token_atoms(text(fn))))
    # UnusedReturn
    outputs = {}
    for b in built.values():
        for a in b['abi']:
            if a.get('type') == 'function' and a.get('outputs'):
                for sig, sel in (b['evm'].get('methodIdentifiers') or {}).items():
                    if sig.startswith(a['name'] + '('):
                        try: outputs.setdefault(bytes.fromhex(sel), X.encode(a['outputs'], 1000, 0xB0))
                        except (ValueError, OverflowError): pass
    done = 0
    for row, con, fn in X.sites(ast, src) if not ONLY else ():
        if row['kind'] == 'VOID' or fn.get('kind') == 'constructor' or fn.get('isConstructor') or done >= 25: continue
        done += 1
        call = next(n for n in T.walk(fn['body']) if n['nodeType'] == 'FunctionCall' and n['src'] == row['src'])
        users = [con] + [c for c in main_cons if c is not con and con['id'] in c.get('linearizedBaseContracts', [])]
        res, info = 'INCONCLUSIVE', {}
        for user in users[:3]:
            b = built.get(user['name'])
            if not b or not b['evm']['deployedBytecode'].get('object'): continue
            code = _code(b, (0xB1 << 144) + 7)
            target = X._calls_at(code, b['evm']['deployedBytecode']['sourceMap'], row['src'])
            if not target: continue
            chain = [by_id[i] for i in user.get('linearizedBaseContracts', []) if i in by_id]
            res, info = X.run_site(code, target, row['kind'], X._entries(fn, chain, b), outputs)
            if res != 'INCONCLUSIVE': break
        label = 1 if res == 'IGNORED' else 0 if res == 'HANDLED' and not info.get('bool_unread') or res == 'DIFFERS' and not info.get('bool_unread') else None
        yield dict(base(con, fn, call), class_id='UnusedReturn', label=label, res=res, forced=info.get('forced'), bool_unread=info.get('bool_unread'), rule=int(row['v13']), rule_v12=int(bool(row['v12'])),
                   atoms_typed=sorted(T.site_atoms(world, fn, call) | T.function_atoms(world, fn, con)))
    # TOD (approve) and AccessControl
    for con in main_cons:
        b = built.get(con['name'])
        if not b or not b['evm']['deployedBytecode'].get('object'): continue
        code, ids = _code(b, int(OWNER, 16)), b['evm'].get('methodIdentifiers') or {}
        for fn in con['nodes']:
            if fn.get('nodeType') != 'FunctionDefinition' or not fn.get('body') or not fn.get('name') or fn.get('visibility') not in ('public', 'external'): continue
            if fn.get('stateMutability') in ('view', 'pure') or fn.get('kind') == 'constructor' or fn.get('isConstructor'): continue
            sig = [a for a in b['abi'] if a.get('type') == 'function' and a['name'] == fn['name'] and len(a['inputs']) == len(fn['parameters']['parameters'])]
            if len(sig) != 1: continue
            if not ONLY and fn['name'] == 'approve' and 'approve(address,uint256)' in ids and 'allowance(address,address)' in ids:
                res, detail = R.run_property(code.hex())
                yield dict(base(con, fn, fn), class_id='TOD', label={'RACE': 1, 'GUARDED': 0, 'OTHER': 0}.get(res), res=res, rule=int(bool(R13.detect(text(fn)))) if R13 else None,
                           atoms_typed=sorted(T.function_atoms(world, fn, con)))
            import exec_confirm_value as E2
            inputs = sig[0]['inputs']; types = [E2.canonical(i) for i in inputs]
            m = [s for s in ids if s == '%s(%s)' % (fn['name'], ','.join(types))]
            if not m: continue
            selector, fs = bytes.fromhex(ids[m[0]]), world.closure(con, fn)
            nodes = [n for f in fs for n in T.walk(f.get('body') or {}) if n['nodeType'] == 'FunctionCall' and n.get('kind') == 'functionCall']
            jobs = []
            outside = [T.type_of(n['expression']) for n in nodes]
            if any(' external' in t and ' view' not in t and ' pure' not in t or 'payable' in t and 'function (bytes' in t for t in outside): jobs.append(('Reentrancy', lambda: _reentrancy(code, inputs, selector, sig[0].get('stateMutability') == 'payable' or bool(sig[0].get('payable')))))
            if 'address' in types and any(t.startswith('bytes') for t in types) and any(t.startswith('function (bytes memory') or t.startswith('function () payable') for t in outside): jobs.append(('CallToUnknown', lambda: run_unknown_call(code, inputs, selector)))
            if any(k == 0 and T.type_of(l).startswith(('address', 'contract')) for f in fs for _, k, _, _, l in T.writes(world, f)):
                jobs.append(('AccessControl', lambda: run_access(code, inputs, selector)))
            for cls, job in jobs:
                if ONLY and cls not in ONLY: continue
                try: label, res = job()
                except (ValueError, OverflowError, TypeError) as e: label, res = None, 'NO_ARGUMENTS'
                atoms = T.function_atoms(world, fn, con) | G.guard_atoms(world, fn, con)
                if cls == 'Reentrancy' and label == 1 and 'C:cond_state_bool_by_sender' in atoms: label, res = None, 'NEEDS_ROLE'      # the storage we chose gave the outsider a role
                yield dict(base(con, fn, fn), class_id=cls, label=label, res=res, rule=None, atoms_typed=sorted(atoms))


R13, ONLY, REPAIR = None, None, False


def pick(pool, per_scope=(8, 3, 5, 6, 4)):
    """Files to compile: per npm scope a few files with a transfer, an approve, an address parameter; no copies, no libraries."""
    seen, todo = set(), []
    want = (re.compile(r'\.(transfer|transferFrom|send)\(|\.call[.({]'), re.compile(r'function\s+approve\('), re.compile(r'function\s+\w+\([^)]*address[^)]*\)[^{;]*(external|public)'),
            re.compile(r'\.call[.({]|onERC\w+Received|_safeMint\('), re.compile(r'function\s+\w+\([^)]*address[^)]*\bbytes\d*\b[^)]*\)'))
    by = {}
    for name, vs in sorted(pool.index.items()):
        if LIB.search(name): continue
        for v, f in vs.items(): by.setdefault(name.split('/')[0], []).append(f)
    for scope in sorted(by):
        files = []
        for f in by[scope]:
            d = json.load(gzip.open(f, 'rt'))
            for p, t in d['sol'].items():
                if SKIP.search(p) or LIB.search(p): continue
                code = strip(t); h = hashlib.sha256(re.sub(r'\s+', '', code).encode()).hexdigest()
                if h in seen or not re.search(r'\bcontract\s', code): continue
                seen.add(h); files.append((h, f, p, [bool(w.search(code)) for w in want]))
        files.sort(); chosen = {}
        for k, cap in enumerate(per_scope):
            for h, f, p, has in [x for x in files if x[3][k]][:cap]: chosen[h] = dict(scope=scope, pkg=f, path=p)
        todo += chosen.values()
    return todo


def main():
    global R13, ONLY, REPAIR
    ap = argparse.ArgumentParser(); ap.add_argument('packages'); ap.add_argument('out'); ap.add_argument('--solc'); ap.add_argument('--wrapper'); ap.add_argument('--exec', dest='ex')
    ap.add_argument('--shard', nargs=2, type=int, default=(0, 1)); ap.add_argument('--todo')
    ap.add_argument('--repair-reentrancy', action='store_true', help='Reentrancy only; look for a storage in which the outsider gets control')
    ap.add_argument('--only', nargs='+', help='only these classes, of Reentrancy, AccessControl, CallToUnknown'); a = ap.parse_args(); ONLY = a.only
    if a.repair_reentrancy: ONLY, REPAIR = ('Reentrancy',), True
    pool = Pool(a.packages)
    if a.todo and not os.path.exists(a.todo): json.dump(pick(pool), open(a.todo, 'w')); print('files', len(json.load(open(a.todo)))); return
    sys.path[:0] = [a.ex, HERE]
    import unused_return_exec as X, approve_race_exec as R
    try: import approve_race_v13 as R13
    except ImportError: pass
    X.load_rules(a.ex); solc = Solc(a.wrapper, a.solc); signal.signal(signal.SIGALRM, _alarm)
    todo = json.load(open(a.todo))
    done = set(json.loads(l)['file'] for l in open(a.out)) if os.path.exists(a.out) else set()
    with open(a.out, 'a') as fo:
        for i, t in enumerate(todo):
            if i % a.shard[1] != a.shard[0]: continue
            pkg = pool.load(t['pkg']); ref = '%s@%s/%s' % (pkg['name'], pkg['version'], t['path'])
            if ref in done: continue
            rows, why, v = [], '', None
            signal.alarm(75)
            try:
                main_key, sources = pool.closure(pkg, t['path'])
                r, why, v = solc.compile(X.U, main_key, sources)
                if r:
                    for row in rows_of(X, R, main_key, sources, r): rows.append(row)
            except Timeout: why = 'timeout'; solc.close()
            except LookupError as e: why = why if why == 'ok' else 'import'; why += ' ' + repr(e)[:80] if why == 'ok' else ''
            except (KeyError, TypeError, IndexError, AttributeError, RecursionError, ValueError, StopIteration, RuntimeError) as e: why = 'ERROR ' + repr(e)[:100]
            except BaseException as e:                              # raised while the EVM runs, the alarm comes back as pyo3's PanicException
                if type(e).__name__ != 'PanicException': raise
                why = 'timeout'
            finally: signal.alarm(0)
            fo.write(json.dumps(dict(file=ref, scope=t['scope'], solc=v and '%d.%d.%d' % v, status=why, rows=rows)) + '\n'); fo.flush()
    solc.close()


if __name__ == '__main__': main()
