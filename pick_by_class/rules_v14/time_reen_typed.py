"""time_reen_typed.py (2026-12-22) - rules v14: two narrow alert shapes for Timestamp and Reentrancy, decided on solc's typed AST.

One ordered walk of each entry function of each most-derived contract: modifiers, internal calls and library calls are followed
(overrides resolved through linearizedBaseContracts), and every value carries the set of sources it was computed from.

  TIME_V14_RANDOM_PAYOUT  a hash over block.timestamp is reduced with % and the result decides who or how much is paid / minted
  REEN_V14_VALUE          low-level call with value to msg.sender or a parameter; a check (or the amount) before the call reads storage
                          slot L; L is not written before the call and is written after it so that the check would have failed
  REEN_V14_HOOK           the same with the ERC721 / ERC1155 receiver hook of a mint or transfer in place of the value call
Everything else is an abstention, not a "safe" verdict. Definitions: human_gold_v1/build_kit.DEF + A23.

Flag RULES_V14_TR (default 0). Off: detect() returns []. Nothing here is wired into the analyzer.
  facts, status = analyze({'a.sol': source})     # [finding, ...] or (None, reason) = abstain; solc binaries as in rules_v13/ur_typed.py
  facts = findings([ast], [source], (0, 8, 19))  # from compact ASTs
"""
import os
import re
import sys

SENDER, PARAM, TS, HTS, RNG, VALUE, XRET, SIZE, ORIGIN, ZERO, OWNER = 'SENDER', 'PARAM', 'TS', 'HTS', 'RNG', 'VALUE', 'XRET', 'CODESIZE', 'ORIGIN', 'ZERO', 'OWNER'
PIDS = {'TIME_V14_RANDOM_PAYOUT': 'Timestamp', 'REEN_V14_VALUE': 'Reentrancy', 'REEN_V14_HOOK': 'Reentrancy'}
_HOOKS = {'onERC721Received', 'onERC1155Received', 'onERC1155BatchReceived'}
_LOCK = re.compile(r'reentran|mutex|lock', re.I)
_ROLE = re.compile(r'role|controller|admin|owner|operator|minter|permission|authori[sz]ed|manager|keeper|members', re.I)
_MINTING = re.compile(r'mint|_beforeTokenTransfer|_afterTokenTransfer|_update|_addToken|_transfer', re.I)
_PAYS = re.compile(r'^_?_?(?:safe)?(?:mint|transfer)(?:From|To|Token|Tokens|NFT)?$', re.I)
_HASH = ('keccak256', 'sha3', 'sha256', 'ripemd160')
MAX_DEPTH, MAX_EVENTS = 9, 6000


class Val:
    __slots__ = ('at', 'loc')

    def __init__(self, at=(), loc=None):
        self.at, self.loc = frozenset(at), loc                               # loc = storage slot this value points to, if any


NONE = Val()


def walk(n):
    if isinstance(n, dict):
        if 'nodeType' in n:
            yield n
        for k, v in n.items():
            if k != 'typeDescriptions' and isinstance(v, (dict, list)):
                yield from walk(v)
    elif isinstance(n, list):
        for x in n:
            yield from walk(x)


def _type(n):
    return ((n or {}).get('typeDescriptions') or {}).get('typeString') or ''


def _tid(n):
    return ((n or {}).get('typeDescriptions') or {}).get('typeIdentifier') or ''


def _pos(n):
    return int(n['src'].split(':')[0])


class File:
    def __init__(self, asts, sources, version):
        self.raw, self.version = {}, version
        for ast, source in zip(asts, sources):                               # src = 'start:length:file index'; offsets count bytes
            self.raw[ast['src'].split(':')[2]] = source.encode('utf-8', 'replace')
        self.id, self.owner = {}, {}
        self.contracts = [n for ast in asts for n in ast.get('nodes', []) if n.get('nodeType') == 'ContractDefinition']
        for n in walk(asts):
            if 'id' in n:
                self.id[n['id']] = n
        for c in self.contracts:
            for m in c.get('nodes', []):
                self.owner[m.get('id')] = c
        based = {b for c in self.contracts for b in (c.get('linearizedBaseContracts') or [])[1:]}
        self.top = [c for c in self.contracts if c.get('contractKind') == 'contract' and c['id'] not in based
                    and not c.get('abstract') and c.get('fullyImplemented', True)]

    def text(self, n):
        a, k, i = n['src'].split(':')
        a, k = int(a), int(k)
        return self.raw[i][a:a + k].decode('utf-8', 'replace')

    def line(self, n):
        return self.raw[n['src'].split(':')[2]].count(b'\n', 0, _pos(n)) + 1


def _params(f):
    return [p for p in ((f.get('parameters') or {}).get('parameters') or [])]


def _sig(f):
    return f.get('name'), tuple(re.sub(r' (?:memory|calldata|storage \w+|storage)', '', _type(p)) for p in _params(f))


def _callee(call):
    """(callee expression, value expression or None, gas expression or None) of f(..), f{value: v, gas: g}(..), f.value(v).gas(g)(..)."""
    e, value, gas = call.get('expression') or {}, None, None
    while True:
        if e.get('nodeType') == 'FunctionCallOptions':
            for nm, o in zip(e.get('names') or [], e.get('options') or []):
                if nm == 'value': value = o
                if nm == 'gas': gas = o
            e = e['expression']
        elif e.get('nodeType') == 'FunctionCall' and (e.get('expression') or {}).get('nodeType') == 'MemberAccess' \
                and e['expression'].get('memberName') in ('value', 'gas') and _tid(e['expression']).startswith('t_function_set'):
            if e['expression']['memberName'] == 'value': value = (e.get('arguments') or [None])[0]
            else: gas = (e.get('arguments') or [None])[0]
            e = e['expression']['expression']
        else:
            return e, value, gas


class Run:
    """The ordered events of one entry function."""

    def __init__(self, F, con, fn):
        self.F, self.con, self.fn = F, con, fn
        self.lin = [F.id[i] for i in con.get('linearizedBaseContracts') or [con['id']] if i in F.id]
        self.ev, self.env, self.mem = [], {}, {}
        self.stack, self.path, self.ctl, self.unchecked = [], (), 0, 0
        self.named_lock = False
        self.returns = [set()]
        for p in _params(fn):
            self.env[p['id']] = Val({PARAM})
        self.call_fn(fn, None)

    # -- helpers
    def emit(self, k, node, **kw):
        if len(self.ev) > MAX_EVENTS:
            raise OverflowError
        self.ev.append(dict(k=k, i=len(self.ev), node=node, path=self.path, stack=tuple(f.get('name') or '' for f in self.stack), fid=self.stack[-1]['id'] if self.stack else None, **kw))
        return self.ev[-1]

    def resolve(self, f, sup=False):
        own = self.F.owner.get(f['id'])
        if own is None or own.get('contractKind') == 'library' or f.get('visibility') == 'private':
            return f
        ids = [c['id'] for c in self.lin]
        if own['id'] not in ids:
            return f
        lin = self.lin
        if sup:
            cur = self.F.owner.get(self.stack[-1]['id'])
            lin = lin[ids.index(cur['id']) + 1:] if cur and cur['id'] in ids else lin
        for c in lin:
            for m in c.get('nodes', []):
                if m.get('nodeType') == f['nodeType'] and _sig(m) == _sig(f) and (m.get('body') or m['nodeType'] != 'FunctionDefinition'):
                    return m
        return f

    def _state(self, d):
        return d is not None and d.get('nodeType') == 'VariableDeclaration' and d.get('stateVariable')

    # -- functions and modifiers
    def call_fn(self, f, args):
        if not f.get('body') or len(self.stack) >= MAX_DEPTH or any(s is f for s in self.stack):
            return NONE
        if args is not None:
            for p, a in zip(_params(f), args):
                self.env[p['id']] = a
        rets = (f.get('returnParameters') or {}).get('parameters') or []
        for r in rets:
            self.env[r['id']] = NONE
        self.stack.append(f)
        self.returns.append(set())
        path = self.path
        mods = [m for m in f.get('modifiers') or []]
        self._mods(f, mods)
        self.path = path
        at = self.returns.pop()
        self.stack.pop()
        for r in rets:
            at |= self.env[r['id']].at
        loc = self.env[rets[0]['id']].loc if len(rets) == 1 else None
        if len(rets) == 1 and self._retloc is not None and 'storage' in _type(rets[0]):
            loc = self._retloc
        return Val(at, loc)

    _retloc = None

    def _mods(self, f, mods):
        if not mods:
            self.block(f['body'])
            return
        m, rest = mods[0], mods[1:]
        d = self.F.id.get((m.get('modifierName') or {}).get('referencedDeclaration'))
        if _LOCK.search((m.get('modifierName') or {}).get('name') or ''):
            self.named_lock = True
        args = [self.expr(a) for a in m.get('arguments') or []]
        if d is None or d.get('nodeType') != 'ModifierDefinition':
            self._mods(f, rest)
            return
        d = self.resolve(d)
        for p, a in zip(_params(d), args):
            self.env[p['id']] = a
        self._cont = getattr(self, '_cont', [])
        self._cont.append((f, rest))
        self.block(d['body']) if d.get('body') else self._mods(f, rest)
        self._cont.pop()

    # -- statements; True when control cannot go on past the statement
    def block(self, st):
        if st is None:
            return False
        path = self.path
        for s in (st.get('statements') or []) if st['nodeType'] in ('Block', 'UncheckedBlock') else [st]:
            if self.stmt(s):
                self.path = path
                return True
        self.path = path
        return False

    def stmt(self, s):
        t = s['nodeType']
        if t == 'Block':
            return self.block(s)
        if t == 'UncheckedBlock':
            self.unchecked += 1
            r = self.block(s)
            self.unchecked -= 1
            return r
        if t == 'PlaceholderStatement':
            if self._cont:
                f, rest = self._cont[-1]
                saved, self._cont = self._cont, self._cont[:-1]
                self._mods(f, rest)
                self._cont = saved
            return False
        if t == 'ExpressionStatement':
            e = s['expression']
            self.expr(e)
            return e['nodeType'] == 'FunctionCall' and re.match(r'_?revert', (e.get('expression') or {}).get('name') or '') is not None

        if t in ('RevertStatement', 'Throw'):
            return True
        if t == 'Return':
            if s.get('expression'):
                v = self.expr(s['expression'])
                self.returns[-1] |= v.at | self._ctl()
                self._retloc = v.loc
            return True
        if t in ('Break', 'Continue'):
            return False
        if t == 'VariableDeclarationStatement':
            v = self.expr(s['initialValue']) if s.get('initialValue') else NONE
            ds = s.get('declarations') or []
            for d in ds:
                if d:
                    self.env[d['id']] = Val(v.at | self._ctl(), v.loc if len(ds) == 1 and d.get('storageLocation') == 'storage' else None)
            return False
        if t == 'IfStatement':
            c = self.expr(s['condition'])
            tr, fa = self._ends(s['trueBody']), self._ends(s.get('falseBody'))
            self.emit('COND', s['condition'], at=c.at, reverts=self._reverts(s['trueBody']) or self._reverts(s.get('falseBody')), gate=s['id'])
            rng, path = RNG in c.at, self.path
            self.ctl += rng
            self.path = path + ((s['id'], 1),)
            self.block(s['trueBody'])
            self.path = path + ((s['id'], 0),)
            if s.get('falseBody'):
                self.block(s['falseBody'])
            self.ctl -= rng
            self.path = path
            if tr and fa:
                return True
            if tr: self.path = path + ((s['id'], 0),)
            elif fa: self.path = path + ((s['id'], 1),)
            return False
        if t in ('ForStatement', 'WhileStatement', 'DoWhileStatement'):
            path = self.path
            if s.get('initializationExpression'): self.stmt(s['initializationExpression'])
            if s.get('condition'):
                c = self.expr(s['condition'])
                self.emit('COND', s['condition'], at=c.at, reverts=False, gate=s['id'])
            self.path = path + ((s['id'], 1),)
            self.block(s['body'])
            if s.get('loopExpression'): self.stmt(s['loopExpression'])
            self.path = path
            return False
        if t == 'TryStatement':
            self.expr(s['externalCall'])
            path = self.path
            for i, c in enumerate(s.get('clauses') or []):
                self.path = path + ((s['id'], i),)
                self.block(c['block'])
            self.path = path
            return False
        if t == 'EmitStatement':
            self.expr(s['eventCall'])
            return False
        if t == 'InlineAssembly':
            txt = self.F.text(s)
            at = {SIZE} if 'extcodesize' in txt else set()
            if 'timestamp()' in txt: at.add('ASM_TS')
            if 'sstore' in txt: self.emit('ASM_SSTORE', s)
            if re.search(r'\bcall\s*\(', txt): self.emit('ASM_CALL', s)
            for x in s.get('externalReferences') or []:
                for r in ([x] if 'declaration' in x else x.values()):
                    d = r.get('declaration') if isinstance(r, dict) else None
                    if d in self.env: self.env[d] = Val(self.env[d].at | at | {'ASM'})
            return False
        return False

    def _ends(self, s):
        if not s: return False
        b = (s.get('statements') or []) if s['nodeType'] in ('Block', 'UncheckedBlock') else [s]
        if not b: return False
        l = b[-1]
        if l['nodeType'] == 'IfStatement': return self._ends(l['trueBody']) and self._ends(l.get('falseBody'))
        if l['nodeType'] == 'Block': return self._ends(l)
        return l['nodeType'] in ('Return', 'Throw', 'RevertStatement') or self._reverts(l)

    def _reverts(self, s):
        if not s: return False
        b = (s.get('statements') or []) if s['nodeType'] in ('Block', 'UncheckedBlock') else [s]
        if not b: return False
        l = b[-1]
        return l['nodeType'] in ('Throw', 'RevertStatement') or l['nodeType'] == 'ExpressionStatement' and l['expression']['nodeType'] == 'FunctionCall' \
            and re.match(r'_?revert', (l['expression'].get('expression') or {}).get('name') or '')

    def _ctl(self):
        return {RNG} if self.ctl else set()

    # -- storage
    def _read(self, loc, node):
        self.emit('READ', node, loc=loc)
        return Val({('ST', loc)} | self.mem.get(loc[0], set()), loc)

    def _write(self, loc, node, op, v):
        chk = self.F.version >= (0, 8, 0) and not self.unchecked
        self.emit('WRITE', node, loc=loc, op=op, at=v.at | self._ctl(), checked=chk)
        keep = {a for a in v.at | self._ctl() if a in (TS, HTS, RNG)}
        if keep: self.mem[loc[0]] = self.mem.get(loc[0], set()) | keep

    def _key(self, v):
        at = v.at - {ZERO}
        if at == {SENDER}: return 'SENDER'
        return '|'.join(sorted(a if isinstance(a, str) else 'ST:%s' % (a[1],) for a in at)) or 'CONST'

    def _assign(self, lhs, v, op, node):
        t = lhs['nodeType']
        if t == 'TupleExpression':
            for c in lhs.get('components') or []:
                if c: self._assign(c, Val(v.at), op, node)
            return
        if t == 'Identifier':
            d = self.F.id.get(lhs.get('referencedDeclaration'))
            if self._state(d):
                self._write((d['id'], ()), node, op, v)
            elif d is not None:
                old = self.env.get(d['id'], NONE)
                at = v.at | self._ctl() | (old.at if op != '=' or self.path else set())
                self.env[d['id']] = Val(at, v.loc if d.get('storageLocation') == 'storage' else None)
            return
        loc = self.place(lhs)
        if loc is not None:
            self._write(loc, node, op, v)
        else:                                                                # element of a memory array / struct
            b = lhs
            while b['nodeType'] in ('IndexAccess', 'MemberAccess'):
                b = b.get('baseExpression') or b.get('expression')
            if b['nodeType'] == 'Identifier' and b.get('referencedDeclaration') in self.env:
                o = self.env[b['referencedDeclaration']]
                self.env[b['referencedDeclaration']] = Val(o.at | v.at | self._ctl(), o.loc)

    def place(self, e):
        """The storage slot an lvalue names (evaluates its index expressions), or None."""
        t = e['nodeType']
        if t == 'Identifier':
            d = self.F.id.get(e.get('referencedDeclaration'))
            if self._state(d): return (d['id'], ())
            return self.env.get(e.get('referencedDeclaration'), NONE).loc
        if t == 'IndexAccess':
            b = self.place(e['baseExpression'])
            k = self.expr(e['indexExpression']) if e.get('indexExpression') else NONE
            return None if b is None else (b[0], b[1] + (self._key(k),))
        if t == 'MemberAccess':
            if not re.match(r'struct ', _type(e['expression'])): return None
            b = self.place(e['expression'])
            return None if b is None else (b[0], b[1] + ('.' + e['memberName'],))
        if t == 'TupleExpression' and len(e.get('components') or []) == 1: return self.place(e['components'][0])
        if t == 'FunctionCall': return self.expr(e).loc
        return None

    # -- expressions
    def expr(self, e):
        if not e: return NONE
        t = e['nodeType']
        if t == 'Literal': return Val({ZERO}) if e.get('value') in ('0', '0x0', '0x00') else NONE
        if t == 'ElementaryTypeNameExpression': return NONE
        if t == 'Identifier':
            nm, d = e.get('name'), self.F.id.get(e.get('referencedDeclaration'))
            if nm == 'now' and d is None: return Val({TS})
            if self._state(d):
                if d.get('constant') or d.get('mutability') in ('constant', 'immutable'): return NONE
                return self._read((d['id'], ()), e)
            return self.env.get(e.get('referencedDeclaration'), NONE)
        if t == 'MemberAccess':
            b, m = e['expression'], e.get('memberName')
            if m == 'selector': return NONE
            if b['nodeType'] == 'Identifier' and self.F.id.get(b.get('referencedDeclaration')) is None:
                k = (b.get('name'), m)
                if k == ('msg', 'sender'): return Val({SENDER})
                if k == ('msg', 'value'): return Val({VALUE})
                if k == ('tx', 'origin'): return Val({ORIGIN})
                if k == ('block', 'timestamp'): return Val({TS})
                if k[0] in ('msg', 'block', 'tx', 'abi'): return Val({'%s.%s' % k})
            if m == 'length' and b['nodeType'] == 'MemberAccess' and b.get('memberName') == 'code':
                return Val(self.expr(b['expression']).at | {SIZE})
            loc = self.place(e) if re.match(r'struct ', _type(b)) else None
            if loc is not None: return self._read(loc, e)
            v = self.expr(b)
            if m == 'balance' and re.match(r'address', _type(b)): return Val(v.at | {'BAL'})
            return Val(v.at)
        if t == 'IndexAccess':
            loc = self.place(e)
            if loc is not None:
                r = self._read(loc, e)
                return Val(r.at | ({RNG} if any(RNG in k.split('|') for k in loc[1]) else set()), loc)
            return Val(self.expr(e['baseExpression']).at | self.expr(e.get('indexExpression')).at)
        if t == 'TupleExpression':
            vs = [self.expr(c) for c in e.get('components') or [] if c]
            return vs[0] if len(vs) == 1 else Val(frozenset().union(*[v.at for v in vs]))
        if t == 'UnaryOperation':
            if e['operator'] in ('++', '--', 'delete'):
                v = self.expr(e['subExpression']) if e['operator'] != 'delete' else NONE
                self._assign(e['subExpression'], v, e['operator'], e)
                return v
            return self.expr(e['subExpression'])
        if t == 'BinaryOperation':
            a, b = self.expr(e['leftExpression']), self.expr(e['rightExpression'])
            at = (a.at | b.at) - {ZERO}
            if e['operator'] == '%' and HTS in a.at: at |= {RNG}
            if e['operator'] in ('<', '<=', '>', '>='): self.emit('CMP', e, a=a.at, b=b.at)
            if e['operator'] == '-': self.emit('SUB', e, a=a.at, b=b.at, checked=self.F.version >= (0, 8, 0) and not self.unchecked)
            if e['operator'] in ('==', '!='):
                s = (a.at, b.at)
                if any(SENDER in x and x <= {SENDER} for x in s):
                    o = s[1] if s[0] == {SENDER} else s[0]
                    if ORIGIN in o: at |= {'EOA'}
                    elif any(isinstance(y, tuple) for y in o) or XRET in o or not o:
                        at |= {'AUTH'}
                        if not any(isinstance(y, tuple) and y[1][1] for y in o): at |= {OWNER}
                if {y for y in a.at if isinstance(y, tuple)} & {y for y in b.at if isinstance(y, tuple)}: at |= {'SELFCMP'}
            return Val(at)
        if t == 'Assignment':
            v = self.expr(e['rightHandSide'])
            if e['operator'] == '%=' and HTS in self.expr(e['leftHandSide']).at | v.at: v = Val(v.at | {RNG, HTS})
            self._assign(e['leftHandSide'], v, e['operator'], e)
            return v
        if t == 'Conditional':
            c = self.expr(e['condition'])
            a, b = self.expr(e['trueExpression']), self.expr(e['falseExpression'])
            return Val(a.at | b.at | ({RNG} & c.at), a.loc or b.loc)
        if t == 'FunctionCall': return self.call(e)
        if t == 'FunctionCallOptions': return self.expr(e['expression'])
        if t == 'NewExpression': return NONE
        return NONE

    def call(self, e):
        kind = e.get('kind')
        args = e.get('arguments') or []
        if kind == 'typeConversion': return self.expr(args[0]) if args else NONE
        if kind == 'structConstructorCall': return Val(frozenset().union(*[self.expr(a).at for a in args]) if args else ())
        c, value, gas = _callee(e)
        name = c.get('name') or c.get('memberName')
        tid = _tid(c)
        d = self.F.id.get(c.get('referencedDeclaration'))
        if c['nodeType'] == 'Identifier' and d is None:
            vs = [self.expr(a) for a in args]
            at = frozenset().union(*[v.at for v in vs]) if vs else frozenset()
            if name in _HASH: return Val(at | ({HTS} if TS in at else set()))
            if name in ('require', 'assert'):
                self.emit('COND', args[0] if args else e, at=vs[0].at if vs else at, reverts=True, gate=None)
                return NONE
            if name in ('blockhash', 'ecrecover'): return Val(at | {name})
            return Val(at)
        if re.match(r't_function_(?:keccak256|sha3|sha256|ripemd160)', tid):
            at = frozenset().union(*[self.expr(a).at for a in args])
            return Val(at | ({HTS} if TS in at else set()))
        base = c.get('expression') if c['nodeType'] == 'MemberAccess' else None
        low = re.match(r't_function_(barecall|bare|baredelegatecall|barestaticcall|send|transfer|arraypush|arraypop|abi\w+|setvalue|setgas)', tid)
        if low:
            k = low.group(1)
            if k.startswith('array'):
                loc = self.place(base)
                v = self.expr(args[0]) if args else NONE
                if loc: self._write(loc, e, 'push' if k == 'arraypush' else 'pop', v)
                return NONE
            tv = self.expr(base) if base and base['nodeType'] != 'ElementaryTypeNameExpression' else NONE
            vs = [self.expr(a) for a in args]
            at = frozenset().union(*[v.at for v in vs]) if vs else frozenset()
            if k.startswith('abi'): return Val(at)
            if k in ('send', 'transfer'):
                self.emit('PAY', e, target=tv.at, amount=at)
                return Val({XRET})
            vv = self.expr(value) if value else NONE
            g = self.F.text(gas) if gas else ''
            capped = bool(int(g) <= 10000 if re.fullmatch(r'\d+', g) else g and not re.search(r'gasleft|msg\.gas', g))   # a gas limit that is not on the page: abstain
            if k in ('barecall', 'bare') and value and vv.at != {ZERO}:
                self.emit('PAY', e, target=tv.at, amount=vv.at)
                self.emit('XCALL', e, how='VALUE', target=tv.at, value=vv.at, capped=capped)
            else:
                self.emit('XCALL', e, how='LOW', target=tv.at, value=frozenset(), capped=capped)
            return Val({XRET})
        ft = re.search(r'\b(external|public|internal|private)\b', _type(c))
        if d is not None and d.get('nodeType') == 'FunctionDefinition' and not tid.startswith('t_function_external') and (
                tid.startswith(('t_function_internal', 't_function_delegatecall')) or 'external' not in _type(c)):
            sup = base is not None and base.get('nodeType') == 'Identifier' and base.get('name') == 'super'
            lib = (self.F.owner.get(d['id']) or {}).get('contractKind') == 'library'
            vs = []
            if base is not None and not sup and len(_params(d)) == len(args) + 1:
                vs.append(self.expr(base) if self.place_ok(base) else NONE)
            vs += [self.expr(a) for a in args]
            f = self.resolve(d, sup)
            if name and _PAYS.match(name) and not lib:
                self.emit('PAY', e, target=vs[0].at if vs else frozenset(), amount=frozenset().union(*[v.at for v in vs]) if vs else frozenset())
            r = self.call_fn(f, vs)
            if name and re.search(r'iscontract', name, re.I): r = Val(r.at | {SIZE})
            return r
        # external call through a type
        tv = self.expr(base) if base is not None else NONE
        vs = [self.expr(a) for a in args]
        if value: self.expr(value)
        view = re.search(r'\b(view|pure|constant)\b', _type(c)) is not None
        if d is not None and d.get('nodeType') in ('EventDefinition', 'ErrorDefinition'): return NONE
        if not view and ('external' in _type(c) or tid.startswith('t_function_external')):
            if name in ('transfer', 'transferFrom', 'safeTransfer', 'safeTransferFrom', 'mint', 'safeMint'):
                i = 1 if name.endswith('From') and len(vs) > 1 else 0
                self.emit('PAY', e, target=vs[i].at if vs else frozenset(), amount=frozenset().union(*[v.at for v in vs]) if vs else frozenset())
            self.emit('XCALL', e, how='HOOK' if name in _HOOKS else 'TYPED', target=tv.at, value=frozenset(), capped=False, name=name,
                      ids=vs[2].at if name == 'onERC721Received' and len(vs) > 2 else frozenset())
        elif view and name in _HOOKS:
            self.emit('XCALL', e, how='LOW', target=tv.at, value=frozenset(), capped=False, name=name)
        at = {XRET}
        if view: at |= tv.at & {SENDER}
        return Val(at)

    def place_ok(self, b):
        return b.get('nodeType') not in ('ElementaryTypeNameExpression',)


# ---- the two decisions -----------------------------------------------------------------------------------------------------------

def _compat(p, q):
    d = dict(p)
    return all(d.get(i, s) == s for i, s in q)


def _st(at):
    return {a[1] for a in at if isinstance(a, tuple)}


def _role(r, upto, path):
    """A check before event `upto` that only a caller with a stored role passes (hasRole, isController[msg.sender], owner())."""
    wrote = {e['loc'] for e in r.ev if e['k'] == 'WRITE'}
    for e in r.ev[:upto]:
        if e['k'] != 'COND' or not e['reverts'] or not _compat(e['path'], path): continue
        for l in _st(e['at']) - wrote:
            if re.search(r'approv|allowance', r.F.id[l[0]]['name'], re.I): continue
            if ('SENDER' in l[1] or 'AUTH' in e['at'] and not l[1]) and _ROLE.search(r.F.id[l[0]]['name'] + ' '.join(k for k in l[1] if k[0] == '.')): return True
    return False


def _loop_again(g, pre):
    return any(g['node'] is x['node'] for x in pre)


def _reentrancy(r):
    F, ev, out = r.F, r.ev, []
    if r.named_lock: return out
    conds = [e for e in ev if e['k'] == 'COND']
    writes = [e for e in ev if e['k'] == 'WRITE']
    for c in ev:
        if c['k'] != 'XCALL' or c['how'] not in ('VALUE', 'HOOK') or c['capped']: continue
        if c['how'] == 'VALUE' and VALUE in c['value']: continue                # refund of the caller's own ETH
        if not c['target'] or not c['target'] <= {SENDER, PARAM}: continue
        # honeypots log to an outside contract that reverts for everyone but the owner; what a stored contract does here is unknown
        if c['how'] == 'VALUE' and any(e['k'] == 'XCALL' and e['how'] == 'TYPED' and _st(e['target']) and _compat(e['path'], c['path']) for e in ev): continue
        gates = {i for i, s in c['path']}
        pre = [g for g in conds if g['i'] < c['i'] and _compat(g['path'], c['path']) and (g['reverts'] or g['gate'] in gates)]
        if any({'EOA', 'AUTH', 'ASM'} & g['at'] for g in pre): continue
        if any(SIZE in g['at'] and SENDER in g['at'] and g['reverts'] for g in pre): continue
        before = [w for w in writes if w['i'] < c['i'] and _compat(w['path'], c['path'])]
        after = [w for w in writes if w['i'] > c['i'] and _compat(w['path'], c['path'])]
        if any(e['k'] == 'ASM_SSTORE' and e['i'] < c['i'] for e in ev): continue
        guard = {}
        for g in pre:
            for l in _st(g['at']): guard.setdefault(l, g)
        # a bool keyed by the caller that must be set and is not consumed here = a role
        wrote = {w['loc'] for w in writes}
        role = [l for l in guard if l[1][-1:] == ('SENDER',) and (re.search(r'\bbool\b', _type(F.id[l[0]])) or '.members' in l[1]) and l not in wrote and guard[l]['reverts']]
        if role or _role(r, c['i'], c['path']): continue
        # some other check that the re-entered call would fail
        def blocks(w):
            if w['loc'] not in guard: return False
            mint = any(_MINTING.search(s) for s in w['stack'][1:])
            keyed = [k for k in w['loc'][1] if not k.startswith('.')]
            if not keyed: return not (mint or w['op'] in ('++', '+=', 'push'))
            return not (mint and 'SENDER' not in keyed[-1:] and 'PARAM' not in keyed[-1:])
        if any(blocks(w) for w in before): continue
        if any(g['i'] > c['i'] and g['reverts'] and 'SELFCMP' in g['at'] and _compat(g['path'], c['path']) for g in conds): continue
        sure = lambda b: set(b['path']) <= set(c['path']) or any(_MINTING.search(s) for s in b['stack'][1:])
        # the token id comes from a counter that is still old during the hook: the re-entered mint asks for the same id and reverts
        if any(w['loc'] in _st(c.get('ids', ())) and not any(b['loc'] == w['loc'] and sure(b) for b in before) for w in after): continue
        amount = _st(c['value'])
        hit = None
        for w in after:
            L = w['loc']
            if L not in guard and L not in amount: continue
            if any(b['loc'] == L for b in before): continue
            keyed = [k for k in L[1] if k[0] != '.']
            if any(g['i'] > c['i'] and g['reverts'] and L in _st(g['at']) and _compat(g['path'], c['path']) and not _loop_again(g, pre) for g in conds) \
                    and not (w['op'] in ('-=', '--') or L in _st(w['at'])): continue        # checked again after the call (timelocks)
            if c.get('ids', frozenset()) - {ZERO} == {PARAM} and 'SENDER' not in keyed: continue                  # the same id cannot be minted twice
            if TS in w['at']: continue                                                      # a cooldown, not an entitlement
            if not keyed and any(x not in c['path'] for x in w['path'] if x[1] == 1): continue
            reads = [x['i'] for x in ev if x['k'] == 'READ' and x['loc'] == L and c['i'] < x['i'] < w['i']]
            if not keyed and not (w['op'] in ('=', 'delete') and not {a for a in w['at'] if isinstance(a, tuple)}): continue   # global counter
            minus = [s for s in ev if s['k'] == 'SUB' and c['i'] < s['i'] < w['i'] and L in _st(s['a'])]
            down = w['op'] in ('-=', '--') or bool(minus)
            cmps = [x for x in ev if x['k'] == 'CMP' and x['i'] < c['i'] and L in _st(x['a'] | x['b'])]
            if (w['op'] in ('+=', '++') or w['op'] == '=' and L in _st(w['at']) and not down) and cmps and all({ZERO} in (x['a'], x['b']) for x in cmps):
                continue                                                                    # `L > 0` stays true when L grows
            fresh = bool(reads) or w['op'] in ('-=', '--')
            if down and fresh:
                rechecked = any(g['k'] == 'COND' and g['reverts'] and c['i'] < g['i'] < w['i'] and L in _st(g['at']) for g in conds)
                if rechecked or (w['checked'] if w['op'] in ('-=', '--') else any(s['checked'] for s in minus)): continue
            if L not in guard and not (down or w['op'] == 'delete' or w['op'] == '='): continue
            hit = (w, L, down)
            break
        if not hit: continue
        w, L, down = hit
        g = guard.get(L)
        out.append(dict(pid='REEN_V14_' + c['how'], node=c['node'], call_src=c['node']['src'], call_line=F.line(c['node']), write_line=F.line(w['node']), check_line=F.line(g['node']) if g else None,
                        slot=F.id[L[0]]['name'] + ''.join('[%s]' % k if k[0] != '.' else k for k in L[1]), op=w['op'], write_stack=w['stack'],
                        paid=any(VALUE in x['at'] and x['reverts'] for x in pre), helper=F.id[c['fid']]['name']))
        break
    return out


def _timestamp(r):
    F = r.F
    for p in r.ev:
        if p['k'] == 'PAY':
            why = 'target' if RNG in p['target'] else 'amount' if RNG in p['amount'] else None
            if not why:
                gates = {i for i, s in p['path']}
                if any(e['k'] == 'COND' and RNG in e['at'] and e['i'] < p['i'] and (e['gate'] in gates or e['reverts'] and _compat(e['path'], p['path'])) for e in r.ev): why = 'gate'
            if why and any(e['k'] == 'COND' and OWNER in e['at'] and e['i'] < p['i'] and (e['reverts'] or e['gate'] in {i for i, s in p['path']}) for e in r.ev): why = None
            if why and _role(r, p['i'], p['path']): why = None
            if why:                                                             # a branch on a slot this call has just set to a constant
                rel = {i for i, s in p['path']} | {i for e in r.ev if e['k'] == 'COND' and RNG in e['at'] and e['i'] < p['i'] for i, s in e['path']}
                for g in r.ev:
                    if g['k'] == 'COND' and g['gate'] in rel and any(w['k'] == 'WRITE' and w['i'] < g['i'] and w['op'] == '=' and w['loc'] in _st(g['at'])
                                                                     and w['loc'][1] and not w['at'] - {ZERO} for w in r.ev): why = None
            if why:
                at = p['target'] | p['amount']
                return [dict(pid='TIME_V14_RANDOM_PAYOUT', node=p['node'], call_line=F.line(p['node']), why=why, sink=F.text(p['node'])[:200], src=sorted(a if isinstance(a, str) else 'ST:' + F.id[a[1][0]]['name'] for a in at),
                             auth=any(e['k'] == 'COND' and 'AUTH' in e['at'] and e['i'] < p['i'] for e in r.ev))]
    return []


def entries(F, con):
    seen = set()
    for i in con.get('linearizedBaseContracts') or [con['id']]:
        for f in (F.id.get(i) or {}).get('nodes', []):
            if f.get('nodeType') != 'FunctionDefinition' or not f.get('body') or f.get('kind') == 'constructor' or f.get('isConstructor'): continue
            if _sig(f) in seen: continue
            seen.add(_sig(f))
            if f.get('visibility') not in ('public', 'external') or f.get('stateMutability') in ('view', 'pure') or f.get('name') == F.owner[f['id']]['name']: continue
            yield f


def findings(asts, sources, version, want=('Timestamp', 'Reentrancy'), only=None, errors=None):
    """asts, sources: one entry per file of the same compilation. A function that cannot be followed gives nothing; `errors` collects why."""
    F, out, seen = File(asts, sources, version), [], set()
    for con in F.top:
        for f in entries(F, con):
            if only and f.get('name') not in only: continue
            try:
                r = Run(F, con, f)
            except (OverflowError, RecursionError):
                continue
            except Exception as x:
                if errors is None: raise
                errors.append('%s.%s %s %s' % (con['name'], f.get('name'), type(x).__name__, x)); continue
            hits = (_reentrancy(r) if 'Reentrancy' in want else []) + (_timestamp(r) if 'Timestamp' in want else [])
            for h in hits:
                k = (h['pid'], f['id'])
                if k in seen: continue
                seen.add(k)
                h.pop('node')
                out.append(dict(h, contract=con['name'], function=f.get('name') or f.get('kind') or 'fallback', line=F.line(f), fsrc=f['src'],
                                nparams=len(_params(f))))
    return out


def enabled():
    return os.environ.get('RULES_V14_TR', '0') == '1'


def analyze(sources, compiler=None, remappings=(), timeout=120, want=('Timestamp', 'Reentrancy')):
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'rules_v13'))
    import ur_typed as U
    sys.setrecursionlimit(max(8000, sys.getrecursionlimit()))
    why = 'no_solc_for_pragma'
    for v in U.candidate_versions(sources, compiler):
        asts, why = U._solc(v, sources, remappings, timeout)
        if asts:
            errors = []
            names = list(sources)
            return findings([asts[n] for n in names], [sources[n] for n in names], v, want, errors=errors), 'ok %d.%d.%d' % v
    return None, why


def detect(sources, on=None, **kw):
    return (analyze(sources, **kw)[0] or []) if (enabled() if on is None else on) else []
