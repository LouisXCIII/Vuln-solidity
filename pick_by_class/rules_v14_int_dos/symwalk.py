"""symwalk.py (2026-12-22) - runs one entry function of a deployable contract symbolically on solc's typed AST (z3 bit vectors).

Modifiers, internal calls and library calls are inlined; every branch is a separate path (at most MAX_PATHS). Loops run twice. Each path keeps
  cons    what has to hold for the path to finish without reverting
  ops     every arithmetic operation (or narrowing cast) that the compiler does not check, with a fresh variable for its result
  writes  storage writes, sends  ETH transfers and low-level calls, exts  calls to other contracts
Free variables are named by origin: P: argument of the caller, S: storage, V: msg.value, W: sender / origin / this, T: time, E: answer of
another contract, H: hash or recovered signer, U: something the walk does not understand, R: result of an unchecked operation.
"""
import re

import z3

import facts as F

MAX_PATHS, MAX_NODES, MAX_TOTAL, MAX_DEPTH, UNROLL = 24, 20000, 30000, 12, 2
W = 256
MAXU = 2 ** 256 - 1
_SAFE = re.compile(r'^_?(?:safe|try)?_?(add|sub|mul|div|mod|plus|minus|times|mult|subtract|multiply|divide|sum)(?:tion)?(?:uint\d*|int\d*|128|256|96|112)?$', re.I)
_SAFE2 = re.compile(r'^(?:safe|checked)(add|sub|mul|div)|^(add|sub|mul|div)\w{0,5}$', re.I)


def noop(st):
    """`{ revert; }` without parentheses compiles and does nothing."""
    body = st.get('statements') or [] if st['nodeType'] == 'Block' else [st]
    return all(b['nodeType'] == 'ExpressionStatement' and b['expression']['nodeType'] == 'Identifier' for b in body)


class Revert(Exception):
    pass


class _Return(Exception):
    pass


class _Break(Exception):
    pass


class _Continue(Exception):
    pass


class Budget(Exception):
    pass


class V:
    """A value: z (z3 bit vector or Bool) or ref (the name of a storage / memory location that holds more than one word)."""
    __slots__ = ('z', 'ref', 'items')

    def __init__(self, z=None, ref=None, items=None):
        self.z, self.ref, self.items = z, ref, items


def bv(n):
    return z3.BitVecVal(n, W)


def int_type(ts):
    """(bits, signed) of an integer type string, else None."""
    m = re.match(r'(u?)int(\d+)\b(?!.*(?:\[|mapping))', ts or '')
    return (int(m[2]), not m[1]) if m else None


def is_ref(ts):
    return bool(re.match(r'(mapping|struct|string|bytes(?!\d))|.*\[', ts or ''))


def tree(e, cap=60):
    n, todo = 0, [e]
    while todo and n <= cap:
        x = todo.pop(); n += 1
        todo += x.children()
    return n


def names(e, memo={}):
    """Free variable names of a z3 expression."""
    top = e.get_id()
    if top in memo:
        return memo[top][1]
    todo = [e]
    while todo:
        x = todo[-1]
        k = x.get_id()
        if k in memo:
            todo.pop(); continue
        ch = x.children()
        miss = [c for c in ch if c.get_id() not in memo]
        if miss:
            todo += miss; continue
        if ch:
            sets = [memo[c.get_id()][1] for c in ch]
            big = max(sets, key=len)
            memo[k] = (x, big if all(q <= big for q in sets) else frozenset().union(*sets))
        else:
            memo[k] = (x, frozenset([x.decl().name()]) if z3.is_const(x) and x.decl().kind() == z3.Z3_OP_UNINTERPRETED else frozenset())
        todo.pop()
    return memo[top][1]


class Path:
    def __init__(self):
        self.cons, self.ops, self.writes, self.sends, self.exts, self.defs, self.asm, self.few, self.alive, self.req, self.alias, self.known = [], [], [], [], [], {}, [], [], [], [], {}, {}
        self.seq = 0


class Exec:
    def __init__(self, leaf, entry, pre08):
        self.leaf, self.u, self.entry, self.pre08 = leaf, leaf.u, entry, pre08
        self.paths, self.nodes, self.types, self.tries, self.slow = [], 0, {}, {}, 0
        todo, total = [[]], 0
        while todo and len(self.paths) < MAX_PATHS and total < MAX_TOTAL:
            self.dec = todo.pop()
            base = len(self.dec)
            self.at, self.p = 0, Path()
            self.env, self.store, self.stack, self.unchecked, self.fresh = {}, {}, [], 0, 0
            self.nodes = 0
            done = True
            try:
                vals = []
                for i, p in enumerate(F.params_of(entry)):
                    vals.append(self.symbol('P:' + (p.get('name') or 'arg%d' % i), F.tstr(p)))
                if entry.get('stateMutability') != 'payable' and not entry.get('payable'):
                    self.p.cons.append(z3.BitVec('V:value', W) == 0)
                self.function(entry, vals)
            except Revert:
                done = False
            except (_Break, _Continue):
                done = False
            for i in range(base, len(self.dec)):
                todo.append(self.dec[:i] + [not self.dec[i]])
            self.p.done = done
            total += self.nodes
            self.paths.append(self.p) if done else None
            if len(todo) > 400:
                break

    # ---- helpers -------------------------------------------------------------------------------------------------------------------
    def new(self, tag, boolean=False):
        self.fresh += 1
        n = '%s#%d' % (tag, self.fresh)
        return z3.Bool(n) if boolean else z3.BitVec(n, W)

    def symbol(self, name, ts):
        if is_ref(ts):
            return V(ref=name)
        self.types[name] = ts
        if ts == 'bool':
            return V(z3.Bool(name))
        x = z3.BitVec(name, W)
        t = int_type(ts)
        if t and t[0] < 256:
            self.p.cons.append(z3.ULT(x, bv(2 ** t[0])) if not t[1] else z3.And(x < bv(2 ** (t[0] - 1)), x >= bv(-2 ** (t[0] - 1))))
        if ts.startswith('address') or ts.startswith('contract'):
            self.p.cons.append(z3.ULT(x, bv(2 ** 160)))
        return V(x)

    def tick(self):
        self.p.seq += 1
        return self.p.seq

    def cond(self, c):
        k = z3.simplify(c)
        if z3.is_false(k):
            raise Revert()
        if not z3.is_true(k):
            self.p.req.append(k)
            self.learn(k)
            self.p.cons.append(c)

    def learn(self, c):
        """Remember what this path has already decided, so that a later test of the same thing does not open a false branch."""
        todo = [z3.simplify(c)]
        while todo:
            c = todo.pop()
            if z3.is_and(c):
                todo += c.children()
            elif z3.is_not(c) and z3.is_or(c.arg(0)):
                todo += [z3.simplify(z3.Not(k)) for k in c.arg(0).children()]
            elif z3.is_not(c):
                self.p.known[c.arg(0).get_id()] = (c.arg(0), False)
            elif not z3.is_true(c) and not z3.is_or(c):
                self.p.known[c.get_id()] = (c, True)

    def decided(self, c):
        k = self.p.known.get(c.get_id())
        if k:
            return k[1]
        if z3.is_not(c):
            v = self.decided(c.arg(0))
            return None if v is None else not v
        if z3.is_and(c) or z3.is_or(c):
            vs = [self.decided(x) for x in c.children()]
            stop = z3.is_or(c)
            return stop if stop in vs else not stop if None not in vs else None
        return None

    def branch(self, c):
        c = z3.simplify(c)
        k = self.decided(c)
        if k is not None:
            return k
        if z3.is_true(c):
            return True
        if z3.is_false(c):
            return False
        if self.at < len(self.dec):
            d = self.dec[self.at]
        else:
            d = True
            self.dec.append(d)
        self.at += 1
        self.p.cons.append(c if d else z3.simplify(z3.Not(c)))
        self.learn(self.p.cons[-1])
        return d

    def num(self, v):
        if v is None or v.z is None:
            return self.new('U:ref')
        if z3.is_bool(v.z):
            return z3.If(v.z, bv(1), bv(0))
        return v.z

    def boo(self, v):
        if v is None or v.z is None:
            return self.new('U:bool', True)
        return v.z if z3.is_bool(v.z) else v.z != 0

    def key(self, v):
        if v is None:
            return '?'
        if v.z is not None:
            z = z3.simplify(v.z)
            if tree(z) > 60:                                                # a shared graph can print exponentially long
                self.p.alive.append(z)
                return 'k%d' % z.get_id()
            return str(z.as_long()) if z3.is_bv_value(z) else re.sub(r'\s+', ' ', z.sexpr()).replace('|', '')
        return v.ref or '?'

    # ---- memory and storage --------------------------------------------------------------------------------------------------------
    def copied(self, v, ts):
        """A struct or array that moves from storage to memory is a copy: later changes do not reach storage."""
        if v is not None and v.ref and v.ref.startswith('S:') and ' memory' in ts and not isinstance(v.items, dict):
            m = str(self.new('M:copy'))
            self.p.alias[m] = v.ref
            for k in [k for k in self.store if k.startswith(v.ref + '.') or k.startswith(v.ref + '[')]:
                self.store[m + k[len(v.ref):]] = self.store[k]
            return V(ref=m)
        return v

    def read(self, ref, ts):
        if ref in self.store:
            return self.store[ref]
        if ref.startswith('M:copy'):
            m = re.match(r'M:copy#\d+', ref)[0]
            return self.read(self.p.alias[m] + ref[len(m):], ts)
        for pre, val in self.store.items():
            if pre.endswith('*') and ref.startswith(pre[:-1]):
                return V(ref=ref) if is_ref(ts) else V(z3.BoolVal(False) if ts == 'bool' else bv(0))
        if is_ref(ts):
            return V(ref=ref)
        v = self.symbol(ref, ts)
        self.store[ref] = v
        return v

    def lvalue(self, e):
        """Name of the location that e denotes, or ('local', id)."""
        e = F.strip_tuple(e)
        t = e.get('nodeType')
        if t == 'Identifier':
            ref = e.get('referencedDeclaration')
            if ref in self.env:
                return ('local', ref)
            d = self.leaf.state.get(ref) or self.u.vars.get(ref)
            return 'S:' + d['name'] if d else 'U:' + str(e.get('name'))
        if t == 'IndexAccess':
            b = self.ev(e['baseExpression'])
            i = self.ev(e.get('indexExpression')) if e.get('indexExpression') else None
            return '%s[%s]' % (b.ref or self.new('U:base'), self.key(i))
        if t == 'MemberAccess':
            b = self.ev(e['expression'])
            return '%s.%s' % (b.ref or self.new('U:base'), e.get('memberName'))
        v = self.ev(e)
        return v.ref or str(self.new('U:lv'))

    def put(self, lhs, val, node, op='='):
        lhs = F.strip_tuple(lhs)
        if lhs is None:
            return
        if lhs['nodeType'] == 'TupleExpression':
            its = val.items if val is not None else None
            comps = lhs.get('components') or []
            for i, c in enumerate(comps):
                if c:
                    self.put(c, its[i] if its and i < len(its) else self.unknown(F.tstr(c)), node)
            return
        loc = self.lvalue(lhs)
        ts = F.tstr(lhs)
        if val is None:
            val = self.unknown(ts)
        if isinstance(loc, tuple):
            self.env[loc[1]] = self.copied(val, ts)
            return
        old = self.read(loc, ts) if not is_ref(ts) else None
        if is_ref(ts):
            if val.items is not None and isinstance(val.items, dict):
                for k, x in val.items.items():
                    self.store['%s.%s' % (loc, k)] = x
                    self.wrote('%s.%s' % (loc, k), None, x, node, '=', lhs)
            elif val.ref and val.ref.startswith('M:') and 't_struct' in F.tid(lhs):
                for k in [k for k in self.store if k.startswith(val.ref + '.')]:
                    self.store[loc + k[len(val.ref):]] = self.store[k]
                    self.wrote(loc + k[len(val.ref):], None, self.store[k], node, '=', lhs)
            else:
                self.store[loc] = V(ref=val.ref or str(self.new('U:obj')))
                self.wrote(loc, None, val, node, op, lhs)
            return
        self.store[loc] = val
        self.wrote(loc, old, val, node, op, lhs)

    def wrote(self, loc, old, val, node, op, lhs):
        if loc.startswith('S:'):
            self.p.writes.append(dict(loc=loc, old=old, val=val, node=node, op=op, lhs=lhs, seq=self.tick(), ncons=len(self.p.cons), fn=self.stack[-1]))

    def unknown(self, ts, tag='U'):
        if is_ref(ts):
            return V(ref=str(self.new(tag + ':obj')))
        if ts == 'bool':
            return V(self.new(tag + ':b', True))
        x = self.new(tag + ':v')
        self.types[x.decl().name()] = ts
        if tag != 'U':
            self.typed(x, ts)
        return V(x)

    def typed(self, x, ts):
        t = int_type(ts)
        if t and t[0] < 256 and not t[1]:
            self.p.cons.append(z3.ULT(x, bv(2 ** t[0])))
        if ts.startswith('address') or ts.startswith('contract'):
            self.p.cons.append(z3.ULT(x, bv(2 ** 160)))

    # ---- arithmetic ----------------------------------------------------------------------------------------------------------------
    def arith(self, op, a, b, ts, node, checked=None, bts=None):
        t = int_type(ts)
        if t is None:
            if z3.is_bv_value(z3.simplify(a)) and z3.is_bv_value(z3.simplify(b)):
                t = (256, False)
            else:
                return self.new('U:arith')
        bits, signed = t
        if checked is None:
            checked = not self.pre08 and not self.unchecked
        a, b = z3.simplify(a), z3.simplify(b)
        if op in '/%':
            if z3.is_bv_value(b) and b.as_long() == 0:
                raise Revert()
            self.cond(b != 0)
            if signed:
                return z3.simplify(a / b if op == '/' else z3.SRem(a, b))
            return z3.simplify(z3.UDiv(a, b) if op == '/' else z3.URem(a, b))
        if op == '**':
            if z3.is_bv_value(a) and z3.is_bv_value(b):
                return bv(pow(a.as_long(), b.as_long(), 2 ** 256))
            if z3.is_bv_value(a) and a.as_long() == 10:                      # 10 ** decimals
                return bv(10 ** 18)
            return self.new('U:pow')
        raw = {'+': a + b, '-': a - b, '*': a * b}[op]
        if z3.is_bv_value(a) and z3.is_bv_value(b):
            return z3.simplify(raw)
        if signed:
            if checked:
                return z3.simplify(raw)
            return z3.simplify(raw) if bits == 256 else self.trunc(raw, bits, True)
        wrap = self.wraps(op, a, b, bits)
        if checked:
            self.cond(z3.Not(wrap))
            return raw
        for o in self.p.ops:                                                 # the same product computed twice is one value
            if o['op'] == op and o['bits'] == bits and (o['a'].eq(a) and o['b'].eq(b) or op != '-' and o['a'].eq(b) and o['b'].eq(a)):
                return o['r']
        r = self.new('R:' + {'+': 'add', '-': 'sub', '*': 'mul'}[op])
        self.p.defs[r.decl().name()] = self.trunc(raw, bits, False)
        self.p.ops.append(dict(op=op, a=a, b=b, bits=bits, wrap=wrap, r=r, node=node, seq=self.tick(), ncons=len(self.p.cons), fn=self.stack[-1], true=None))
        return r

    @staticmethod
    def wraps(op, a, b, bits):
        top = bv(2 ** bits - 1)
        if op == '+':
            return z3.UGT(a, top - b)
        if op == '-':
            return z3.ULT(a, b)
        if sum(1 for n in names(a) if n[:2] in ('P:', 'R:', 'U:') and not n.endswith('.length')) == 0:
            a, b = b, a                                                      # divide by the price or the count, not by the free argument
        return z3.And(b != 0, z3.UGT(a, z3.UDiv(top, b)))

    @staticmethod
    def trunc(x, bits, signed):
        if bits == 256:
            return x
        lo = z3.Extract(bits - 1, 0, x)
        return z3.simplify(z3.SignExt(W - bits, lo) if signed else z3.ZeroExt(W - bits, lo))

    def convert(self, v, src, dst, node):
        if is_ref(dst) or v.z is None:
            return v if v.ref else self.unknown(dst)
        if z3.is_bool(v.z):
            return v
        a, b = int_type(src), int_type(dst)
        if dst.startswith('address') or dst.startswith('contract'):
            return v
        if b and (a is None or b[0] < a[0]) and not z3.is_bv_value(z3.simplify(v.z)):
            if a is None and not src.startswith('address'):
                return V(self.trunc(v.z, b[0], b[1]))
            if a and not a[1] and not b[1] and names(v.z):
                r = self.new('R:cast')
                self.p.defs[r.decl().name()] = self.trunc(v.z, b[0], False)
                self.p.ops.append(dict(op='cast', a=v.z, b=bv(0), bits=b[0], wrap=z3.UGE(v.z, bv(2 ** b[0])), r=r, node=node, seq=self.tick(),
                                       ncons=len(self.p.cons), fn=self.stack[-1], true=v.z))
                return V(r)
            return V(self.trunc(v.z, b[0], b[1]))
        return v

    # ---- expressions ---------------------------------------------------------------------------------------------------------------
    def ev(self, e):
        self.nodes += 1
        if self.nodes > MAX_NODES:
            raise Budget()
        if not isinstance(e, dict):
            return V(ref='?')
        return getattr(self, 'e_' + e.get('nodeType', 'x'), self.e_other)(e)

    def e_other(self, e):
        return self.unknown(F.tstr(e))

    def e_Literal(self, e):
        ts, val = F.tstr(e), e.get('value')
        if e.get('kind') == 'bool':
            return V(z3.BoolVal(val == 'true'))
        if e.get('kind') in ('string', 'hexString', 'unicodeString'):
            return V(ref='lit:' + str(val)[:40])
        m = re.match(r'(?:int_const |rational_const )(-?\d+)(?: / (\d+))?$', ts)
        if m:
            return V(bv(int(m[1]) // int(m[2] or 1)))
        try:
            return V(bv(int(str(val).replace('_', ''), 0)))
        except ValueError:
            return self.unknown(ts)

    def e_TupleExpression(self, e):
        c = e.get('components') or []
        if e.get('isInlineArray'):
            r = str(self.new('M:arr'))
            for i, x in enumerate(c):
                self.store['%s[%d]' % (r, i)] = self.ev(x)
            self.store[r + '.length'] = V(bv(len(c)))
            return V(ref=r)
        if len(c) == 1:
            return self.ev(c[0])
        return V(items=[self.ev(x) if x else None for x in c])

    def e_ElementaryTypeNameExpression(self, e):
        return V(ref='type')

    def e_Identifier(self, e):
        n, tid = e.get('name'), F.tid(e)
        if n == 'this':
            return V(z3.BitVec('W:this', W))
        if n == 'now':
            return V(z3.BitVec('T:now', W))
        ref = e.get('referencedDeclaration')
        if ref in self.env:
            return self.env[ref]
        d = self.leaf.state.get(ref) or self.u.vars.get(ref)
        if d is not None:
            if d.get('constant') and d.get('value') and len(self.stack) < MAX_DEPTH and not is_ref(F.tstr(d)):
                return self.ev(d['value'])
            return self.read('S:' + d['name'], F.tstr(d))
        if tid.startswith('t_magic') or tid.startswith('t_type') or 't_function' in tid:
            return V(ref=n)
        return self.unknown(F.tstr(e))

    def e_MemberAccess(self, e):
        base, name, bt, ts = e['expression'], e.get('memberName'), F.tid(e['expression']), F.tstr(e)
        if bt == 't_magic_message':
            if name == 'sender':
                return V(z3.BitVec('W:sender', W))
            if name == 'value':
                return V(z3.BitVec('V:value', W))
            return V(ref='P:msgdata') if name == 'data' else self.unknown(ts)
        if bt == 't_magic_transaction':
            return V(z3.BitVec('W:origin' if name == 'origin' else 'T:gasprice', W))
        if bt == 't_magic_block':
            return V(z3.BitVec({'timestamp': 'T:now', 'number': 'T:number'}.get(name, 'T:' + str(name)), W))
        if bt.startswith('t_magic_meta') or bt.startswith('t_type'):
            if name == 'max':
                m = int_type(ts)
                return V(bv(2 ** (m[0] - m[1]) - 1)) if m else self.unknown(ts)
            if name == 'min':
                return V(bv(0))
            d = self.u.vars.get(e.get('referencedDeclaration'))
            if d is not None:
                return self.ev(d['value']) if d.get('constant') and d.get('value') and not is_ref(F.tstr(d)) else self.read('S:' + d['name'], F.tstr(d))
            if re.match(r'enum', ts):
                return V(bv(sum(map(ord, name or '')) % 251 + 1 if name else 0)) if not self.enum_index(e) else V(bv(self.enum_index(e) - 1))
            return V(ref=str(name))
        if bt.startswith('t_magic'):
            return self.unknown(ts)
        if name == 'selector':
            return V(bv(0xabcdef))
        b = self.ev(base)
        if name == 'balance' and re.match('t_(address|contract)', bt):
            return self.read('S:ethbal(%s)' % self.key(b), 'uint256')
        if name in ('code', 'codehash') and re.match('t_address', bt):
            return V(ref='S:code(%s)' % self.key(b))
        if name == 'length':
            if b.ref is None or b.ref.startswith('type'):
                return V(bv(32))
            return self.read(b.ref + '.length', 'uint256')
        if isinstance(b.items, dict) and name in b.items:
            return b.items[name]
        if b.ref and 't_struct' in bt:
            return self.read('%s.%s' % (b.ref, name), ts)
        return V(ref=str(name)) if 'function' in ts else self.unknown(ts)

    def enum_index(self, e):
        ref = e.get('referencedDeclaration')
        for c in self.u.contracts.values():
            for m in c.get('nodes', []):
                if m.get('nodeType') == 'EnumDefinition':
                    for i, x in enumerate(m.get('members') or []):
                        if x.get('id') == ref or (ref is None and x.get('name') == e.get('memberName') and m['name'] in F.tstr(e)):
                            return i + 1
        return 0

    def e_IndexAccess(self, e):
        if F.tid(e['baseExpression']).startswith('t_type'):
            return V(ref='type')
        loc = self.lvalue(e)
        b = F.tid(e['baseExpression'])
        if b.startswith('t_bytes') and not b.startswith('t_bytes_'):
            return self.unknown(F.tstr(e))
        if 't_array' in b[:8] and loc.count('[') and '.length' not in loc:
            base = self.ev(e['baseExpression'])
            i = self.ev(e.get('indexExpression'))
            m = re.search(r'\[(\d+)\]\D*$', b) if not b.endswith('dyn') else None
            if base.ref and 'dyn' in b and not base.ref.startswith('M:'):
                self.cond(z3.ULT(self.num(i), self.num(self.read(base.ref + '.length', 'uint256'))))
        return self.read(loc, F.tstr(e))

    def e_IndexRangeAccess(self, e):
        return V(ref=str(self.new('P:slice')))

    def e_UnaryOperation(self, e):
        op, sub = e.get('operator'), e['subExpression']
        if op == '!':
            return V(z3.simplify(z3.Not(self.boo(self.ev(sub)))))
        if op in ('++', '--'):
            v = self.ev(sub)
            ts = F.tstr(sub)
            if F.strip_tuple(sub).get('memberName') == 'length':
                self.put_length(sub, op)
                return v
            r = V(self.arith(op[0], self.num(v), bv(1), ts, e))
            self.put(sub, r, e, op)
            return r if e.get('prefix') else v
        if op == 'delete':
            ts = F.tstr(sub)
            if is_ref(ts):
                loc = self.lvalue(sub)
                if not isinstance(loc, tuple):
                    for k in [k for k in self.store if k.startswith(loc)]:
                        del self.store[k]
                    self.store[loc + '*'] = V(bv(0))
                    self.wrote(loc, None, V(bv(0)), e, 'delete', sub)
            else:
                self.put(sub, V(z3.BoolVal(False) if ts == 'bool' else bv(0)), e, 'delete')
            return V(ref='?')
        v = self.ev(sub)
        if op == '-':
            return V(z3.simplify(-self.num(v)))
        if op == '~':
            return V(self.trunc(~self.num(v), (int_type(F.tstr(e)) or (256, 0))[0], False))
        return v

    def put_length(self, sub, op):
        m = F.strip_tuple(sub)
        b = self.ev(m['expression'])
        if b.ref:
            cur = self.num(self.read(b.ref + '.length', 'uint256'))
            self.store[b.ref + '.length'] = V(z3.simplify(cur + 1 if op == '++' else cur - 1))

    def e_BinaryOperation(self, e):
        op = e['operator']
        if op in ('&&', '||'):
            l = self.boo(self.ev(e['leftExpression']))
            l = z3.simplify(l)
            if z3.is_false(l) and op == '&&' or z3.is_true(l) and op == '||':
                return V(l)
            if any(n['nodeType'] == 'Assignment' or n['nodeType'] == 'FunctionCall' and n.get('kind') == 'functionCall' for n in F._walk(e['rightExpression'])):
                if self.branch(l) != (op == '&&'):                           # the right side may change something: run it only when it runs
                    return V(z3.BoolVal(op == '||'))
                return V(self.boo(self.ev(e['rightExpression'])))
            mark = len(self.p.cons)
            r = self.boo(self.ev(e['rightExpression']))
            for i in range(mark, len(self.p.cons)):
                self.p.cons[i] = z3.Implies(l if op == '&&' else z3.Not(l), self.p.cons[i])
            return V(z3.simplify(z3.And(l, r) if op == '&&' else z3.Or(l, r)))
        lv, rv = self.ev(e['leftExpression']), self.ev(e['rightExpression'])
        lt, rt = F.tstr(e['leftExpression']), F.tstr(e['rightExpression'])
        if op in F._CMP:
            if lv.z is None or rv.z is None:
                return V(self.new('U:cmp', True))
            if z3.is_bool(lv.z) and z3.is_bool(rv.z):
                return V(z3.simplify(lv.z == rv.z if op == '==' else lv.z != rv.z))
            a, b = self.num(lv), self.num(rv)
            sg = (int_type(lt) or (0, False))[1] or (int_type(rt) or (0, False))[1]
            f = {'==': lambda: a == b, '!=': lambda: a != b, '<': lambda: a < b if sg else z3.ULT(a, b), '<=': lambda: a <= b if sg else z3.ULE(a, b),
                 '>': lambda: a > b if sg else z3.UGT(a, b), '>=': lambda: a >= b if sg else z3.UGE(a, b)}[op]
            return V(f())                                                    # not simplified: the shape `x - y >= 0` is wanted later
        a, b = self.num(lv), self.num(rv)
        ts = F.tstr(e)
        if op in ('+', '-', '*', '/', '%', '**'):
            m = re.match(r'(?:int_const |rational_const )(-?\d+)$', ts)
            return V(bv(int(m[1]))) if m else V(self.arith(op, a, b, ts, e))
        if op in ('&', '|', '^'):
            return V(z3.simplify({'&': a & b, '|': a | b, '^': a ^ b}[op]))
        if op in ('<<', '>>'):
            bits = (int_type(ts) or (256, 0))[0]
            return V(self.trunc(a << b, bits, False) if op == '<<' else z3.simplify(z3.LShR(a, b)))
        return self.unknown(ts)

    def e_Conditional(self, e):
        c = self.boo(self.ev(e['condition']))
        return self.ev(e['trueExpression'] if self.branch(c) else e['falseExpression'])

    def e_Assignment(self, e):
        lhs, op = e['leftHandSide'], e['operator']
        rv = self.ev(e['rightHandSide'])
        if op == '=':
            ls = F.strip_tuple(lhs)
            if ls.get('nodeType') == 'MemberAccess' and ls.get('memberName') == 'length' and 't_array' in F.tid(ls['expression']):
                b = self.ev(ls['expression'])
                if b.ref:
                    self.store[b.ref + '.length'] = rv
                return rv
            self.put(lhs, rv, e)
            return rv
        lv = self.ev(lhs)
        ts = F.tstr(lhs)
        o = op[:-1]
        a, b = self.num(lv), self.num(rv)
        if o in ('+', '-', '*', '/', '%'):
            r = V(self.arith(o, a, b, ts, e))
        elif o in ('&', '|', '^'):
            r = V(z3.simplify({'&': a & b, '|': a | b, '^': a ^ b}[o]))
        else:
            r = V(z3.simplify(a << b if o == '<<' else z3.LShR(a, b)))
        if F.strip_tuple(lhs).get('memberName') == 'length':
            return r
        self.put(lhs, r, e, op)
        return r

    def e_FunctionCallOptions(self, e):
        return self.ev(e['expression'])

    def e_NewExpression(self, e):
        return V(ref='new')

    # ---- calls ---------------------------------------------------------------------------------------------------------------------
    def e_FunctionCall(self, e):
        args, ts = e.get('arguments') or [], F.tstr(e)
        if e.get('kind') == 'typeConversion':
            return self.convert(self.ev(args[0]), F.tstr(args[0]), ts, e)
        c, opts = F.callee(e)
        if e.get('kind') == 'structConstructorCall':
            vals = [self.ev(a) for a in args]
            ns = e.get('names') or self.members(c)
            return V(items=dict(zip(ns, vals))) if ns and len(ns) >= len(vals) else V(ref=str(self.new('U:struct')))
        ct = F.tid(c) if c.get('nodeType') != 'NewExpression' else ''
        name = c.get('memberName') if c.get('nodeType') == 'MemberAccess' else c.get('name')
        ident = c.get('nodeType') == 'Identifier'
        own = (c.get('referencedDeclaration') or 0) in self.u.functions
        if ident and not own and name in ('require', 'assert') and args:
            self.cond(self.boo(self.ev(args[0])))
            return V(ref='?')
        if ident and not own and name == 'revert' or ct.startswith('t_function_error'):
            raise Revert()
        if c.get('nodeType') == 'NewExpression':
            vals = [self.ev(a) for a in args]
            if 'contract' in ts:
                return self.unknown(ts, 'E')
            r = str(self.new('M:new'))
            if vals:
                self.store[r + '.length'] = vals[0]
            self.store[r + '[*'] = V(bv(0))
            return V(ref=r)
        low = re.match(r't_function_(barecall|baredelegatecall|barecallcode|barestaticcall|bare|send|transfer)[_$]', ct)
        if low:
            target = self.ev(c.get('expression') or {})
            vals = [self.ev(a) for a in args]
            kind = low[1]
            amount = self.num(vals[0]) if kind in ('send', 'transfer') and vals else self.num(self.ev(opts['value'])) if opts.get('value') else bv(0)
            ok = None if kind == 'transfer' else self.new('E:ok', True)
            self.p.sends.append(dict(kind=kind, target=target, amount=amount, ok=ok, node=e, seq=self.tick(), ncons=len(self.p.cons), fn=self.stack[-1],
                                     gas=opts.get('gas'), data=vals if kind.startswith('bare') else []))
            if ok is None:
                return V(ref='?')
            return V(ok, items=[V(ok), V(ref=str(self.new('E:ret')))])
        if not own and (name in ('selfdestruct', 'suicide') or ct.startswith('t_function_selfdestruct')):
            [self.ev(a) for a in args]
            self.p.exts.append(dict(name='selfdestruct', args=[], node=e, seq=self.tick(), target=None))
            return V(ref='?')
        if name == 'ecrecover' and not own:
            [self.ev(a) for a in args]
            return V(z3.BitVec('H:signer', W))
        if re.match(r't_function_(keccak256|sha3|sha256|ripemd160)', ct):
            [self.ev(a) for a in args]
            return V(self.new('H:hash'))
        if F.tid(c.get('expression') or {}) == 't_magic_abi' or re.match(r't_function_(abi|bytesconcat|stringconcat)', ct):
            [self.ev(a) for a in args]
            return self.unknown(ts, 'P' if name == 'decode' else 'M')
        f = self.leaf.resolve(c.get('referencedDeclaration'), bool(c.get('nodeType') == 'MemberAccess' and re.match(r't_(super|type\$_t_(super|contract))', F.tid(c.get('expression') or {}))))
        external = '_external_' in ct or ct.startswith('t_function_external') or (' external' in F.tstr(c) and 'internal' not in F.tstr(c))
        if f is not None and external and (self.u.owner.get(f['id']) or {}).get('contractKind') == 'library':
            external = False
        if f is not None and not external and f.get('body'):
            vals = [self.ev(a) for a in args]
            ats = [F.tstr(a) for a in args]
            if c.get('nodeType') == 'MemberAccess' and len(F.params_of(f)) == len(args) + 1:
                vals.insert(0, self.ev(c['expression'])); ats.insert(0, F.tstr(c['expression']))
            if e.get('names'):
                order = [p.get('name') for p in F.params_of(f)]
                if set(order) == set(e['names']):
                    by = dict(zip(e['names'], vals))
                    vals = [by[n] for n in order]
            return self.safe_math(f, vals, e) or self.function(f, vals)
        base = self.ev(c['expression']) if c.get('nodeType') == 'MemberAccess' else None
        vals = [self.ev(a) for a in args]
        for o in opts.values():
            self.ev(o)
        if external:
            view = bool(re.search(r'\b(view|pure|constant)\b', F.tstr(c)))
            sees = any(v is not None and v.z is not None and names(v.z) & {'W:sender', 'W:origin'} for v in vals)
            r = self.result(ts, 'E')
            self.p.exts.append(dict(name=name, args=vals, node=e, seq=self.tick(), target=base, view=view, sees=sees, ret=r, ncons=len(self.p.cons)))
            return r
        if 'arraypush' in ct or 'bytearraypush' in ct or (name == 'push' and base is not None):
            b = base
            obj = self.ev(c['expression']['expression']) if c.get('expression', {}).get('nodeType') == 'x' else b
            if obj is not None and obj.ref:
                ln = self.num(self.read(obj.ref + '.length', 'uint256'))
                loc = '%s[%s]' % (obj.ref, self.key(V(ln)))
                if vals:
                    if isinstance(vals[0].items, dict):
                        for k, x in vals[0].items.items():
                            self.store['%s.%s' % (loc, k)] = x
                            self.wrote('%s.%s' % (loc, k), None, x, e, 'push', c['expression'])
                    elif vals[0].ref and vals[0].ref.startswith('M:'):
                        for k in [k for k in self.store if k.startswith(vals[0].ref + '.')]:
                            self.store[loc + k[len(vals[0].ref):]] = self.store[k]
                            self.wrote(loc + k[len(vals[0].ref):], None, self.store[k], e, 'push', c['expression'])
                    else:
                        self.store[loc] = vals[0]
                        self.wrote(loc, None, vals[0], e, 'push', c['expression'])
                self.store[obj.ref + '.length'] = V(z3.simplify(ln + 1))
                return V(ref=loc) if 'struct' in ts else V(z3.simplify(ln + 1))
            return V(ref='?')
        if 'arraypop' in ct or (name == 'pop' and base is not None):
            if base is not None and base.ref:
                ln = self.num(self.read(base.ref + '.length', 'uint256'))
                self.store[base.ref + '.length'] = V(z3.simplify(ln - 1))
            return V(ref='?')
        if 'blockhash' in ct or name == 'blockhash':
            return V(self.new('T:blockhash'))
        if name in ('gasleft',):
            return V(self.new('T:gas'))
        if re.match(r't_function_(event|log)', ct) or name in ('log0', 'log1', 'log2', 'log3'):
            return V(ref='?')
        self.p.asm.append('call ' + str(name))
        return self.result(ts, 'U')

    def members(self, c):
        ref = c.get('referencedDeclaration')
        for con in self.u.contracts.values():
            for m in con.get('nodes', []):
                if m.get('nodeType') == 'StructDefinition' and m.get('id') == ref:
                    return [x['name'] for x in m['members'] if 'mapping' not in F.tstr(x)]
        return None

    def result(self, ts, tag):
        if ts.startswith('tuple('):
            inner = ts[6:-1]
            parts = [p.strip() for p in inner.split(',')] if inner else []
            if not parts:
                return V(ref='?')
            return V(items=[self.unknown(p, tag) for p in parts])
        return self.unknown(ts, tag)

    def safe_math(self, f, vals, node):
        """a.add(b) of a library that reverts on overflow, as one checked operation; None if f is not that."""
        ps = F.params_of(f)
        rets = ((f.get('returnParameters') or {}).get('parameters')) or []
        m = _SAFE.match(f.get('name') or '') or _SAFE2.match(f.get('name') or '')
        if not m or len(rets) != 1 or len(ps) not in (2, 3) or not all(int_type(F.tstr(p)) for p in ps[:2]) or not int_type(F.tstr(rets[0])):
            return None
        if len(ps) == 3 and int_type(F.tstr(ps[2])):
            return None
        word = next(g for g in m.groups() if g).lower()
        op = {'a': '+', 'p': '+', 's': '-', 'm': '*', 'd': '/', 't': '*'}[word[0]]
        op = {'mod': '%', 'minus': '-', 'sum': '+'}.get(word, op)
        text = re.sub(r'//[^\n]*|/\*[\s\S]*?\*/', '', self.u.text(f['body']))
        seen = {n['operator'] for n in F._walk(f['body']) if n['nodeType'] in ('BinaryOperation',) and n['operator'] in '+-*/%'}
        if not seen and not re.search(r'\.\s*(add|sub|mul|div|mod)\s*\(|\b(add|sub|mul|div|mod)\s*\(', text) or (seen and op not in seen):
            return None
        if self.pre08 or 'unchecked' in text:
            if op in '+-*' and not re.search(r'\brequire\b|\bassert\b|\brevert\b|\bthrow\b', text) and seen:
                return None
        a, b = self.num(vals[0]), self.num(vals[1])
        return V(self.arith(op, a, b, F.tstr(ps[0]), node, checked=True))

    def function(self, f, vals):
        if len(self.stack) >= MAX_DEPTH or sum(x is f for x in self.stack) > 1:
            self.p.asm.append('depth')
            return self.unknown('')
        saved = dict(self.env)
        for p, v in zip(F.params_of(f), vals or []):
            self.env[p['id']] = v
        rets = ((f.get('returnParameters') or {}).get('parameters')) or []
        for r in rets:
            ts = F.tstr(r)
            self.env[r['id']] = V(ref=str(self.new('M:ret'))) if is_ref(ts) else V(z3.BoolVal(False) if ts == 'bool' else bv(0))
        self.stack.append(f)
        un, self.unchecked = self.unchecked, 0
        self.retval = None
        self.mods(f.get('modifiers') or [], f, rets)
        self.unchecked = un
        self.stack.pop()
        out = [self.env.get(r['id']) for r in rets]
        for k in list(self.env):
            if k in saved:
                self.env[k] = saved[k]
        return out[0] if len(out) == 1 else V(items=out) if out else V(ref='?')

    def mods(self, ms, f, rets):
        if not ms:
            try:
                self.stmt(f.get('body'), None)
            except _Return as r:
                v = r.args[0]
                if v is not None and rets:
                    if len(rets) == 1:
                        self.env[rets[0]['id']] = v
                    else:
                        for i, x in enumerate(rets):
                            self.env[x['id']] = v.items[i] if isinstance(v.items, list) and i < len(v.items) else self.unknown(F.tstr(x))
            return
        nm = ms[0]['modifierName']
        m = self.u.modifiers.get(nm.get('referencedDeclaration'))
        if m is None:
            return self.mods(ms[1:], f, rets)
        m = self.leaf.mods.get(m['name'], m)
        for p, a in zip(F.params_of(m), ms[0].get('arguments') or []):
            self.env[p['id']] = self.ev(a)
        un, self.unchecked = self.unchecked, 0
        try:
            self.stmt(m.get('body'), lambda: self.mods(ms[1:], f, rets))
        except _Return:
            pass
        self.unchecked = un

    # ---- statements ----------------------------------------------------------------------------------------------------------------
    def stmt(self, s, rest):
        if not s:
            return
        t = s['nodeType']
        if t in ('Block', 'UncheckedBlock'):
            self.unchecked += t == 'UncheckedBlock'
            try:
                for x in s.get('statements') or []:
                    self.stmt(x, rest)
            finally:
                self.unchecked -= t == 'UncheckedBlock'
        elif t == 'PlaceholderStatement':
            if rest:
                un, self.unchecked = self.unchecked, 0
                rest()
                self.unchecked = un
        elif t == 'ExpressionStatement':
            self.ev(s['expression'])
        elif t == 'VariableDeclarationStatement':
            v = self.ev(s['initialValue']) if s.get('initialValue') else None
            ds = s.get('declarations') or []
            if len(ds) == 1:
                d = ds[0]
                ts = F.tstr(d)
                self.env[d['id']] = self.copied(v, ts) if v is not None else V(ref=str(self.new('M:loc'))) if is_ref(ts) else V(z3.BoolVal(False) if ts == 'bool' else bv(0))
                if isinstance(self.env[d['id']].items, dict):
                    r = str(self.new('M:st'))
                    for k, x in v.items.items():
                        self.store['%s.%s' % (r, k)] = x
                    self.env[d['id']] = V(ref=r)
            else:
                its = v.items if v is not None and isinstance(v.items, list) else None
                for i, d in enumerate(ds):
                    if d:
                        self.env[d['id']] = its[i] if its and i < len(its) and its[i] is not None else self.unknown(F.tstr(d))
        elif t == 'IfStatement':
            c = self.boo(self.ev(s['condition']))
            if F._only_reverts(s['trueBody']):
                self.cond(z3.Not(c))
                self.stmt(s.get('falseBody'), rest)
            elif not s.get('falseBody') and noop(s['trueBody']):
                pass
            elif self.branch(c):
                self.stmt(s['trueBody'], rest)
            else:
                self.stmt(s.get('falseBody'), rest)
        elif t in ('ForStatement', 'WhileStatement', 'DoWhileStatement'):
            self.loop(s, t, rest)
        elif t == 'Return':
            v = self.ev(s['expression']) if s.get('expression') else None
            raise _Return(v)
        elif t in ('Throw', 'RevertStatement'):
            raise Revert()
        elif t == 'Break':
            raise _Break()
        elif t == 'Continue':
            raise _Continue()
        elif t == 'TryStatement':
            v = self.ev(s['externalCall'])
            cl = s.get('clauses') or []
            ok = self.branch(self.new('E:try', True))
            c = cl[0] if ok or len(cl) < 2 else cl[1]
            for p in ((c.get('parameters') or {}).get('parameters')) or []:
                self.env[p['id']] = self.unknown(F.tstr(p), 'E')
            self.stmt(c['block'], rest)
        elif t == 'InlineAssembly':
            self.assembly(s)
        elif t == 'EmitStatement':
            for a in (s.get('eventCall') or {}).get('arguments') or []:
                self.ev(a)

    def loop(self, s, t, rest):
        self.stmt(s.get('initializationExpression'), rest)
        ran = 0
        try:
            while True:
                if s.get('condition') and not (t == 'DoWhileStatement' and ran == 0):
                    raw = self.boo(self.ev(s['condition']))
                    c = z3.simplify(raw)
                    if z3.is_false(c):
                        return
                    known = z3.is_true(c)
                    if not known:
                        self.few(raw)
                        if ran >= UNROLL:
                            return
                        self.cond(c)
                    elif ran >= 9:
                        self.p.asm.append('long loop')
                        return
                elif ran >= UNROLL:
                    return
                try:
                    self.stmt(s['body'], rest)
                except _Continue:
                    pass
                self.stmt(s.get('loopExpression'), rest)
                ran += 1
        except _Break:
            pass

    def few(self, c):
        """The block gas limit: a counting loop cannot run more than about a thousand times."""
        if z3.is_not(c):
            c = c.arg(0)
        k = c.decl().kind()
        if k in (z3.Z3_OP_ULT, z3.Z3_OP_ULEQ, z3.Z3_OP_UGT, z3.Z3_OP_UGEQ, z3.Z3_OP_EQ) and z3.is_bv(c.arg(0)) and c.arg(0).size() == W:
            a, b = c.arg(0), c.arg(1)
            self.p.few.append(z3.Or(z3.ULE(a - b, bv(1000)), z3.ULE(b - a, bv(1000))))

    def assembly(self, s):
        text = self.u.text(s)
        self.p.asm.append(text[:200])
        if re.search(r'\b(revert|invalid|return|stop|selfdestruct)\s*\(', text):
            if not re.search(r'\b(if|switch|for)\b', text) and re.search(r'\b(revert|invalid)\s*\(', text):
                raise Revert()
            self.p.cons.append(self.new('U:asm', True))                      # it may stop the call: this path is not understood
        for r in s.get('externalReferences') or []:
            for x in ([r] if 'declaration' in r else list(r.values())):
                if isinstance(x, dict) and x.get('declaration') in self.env:
                    w = [k for k in (r if 'declaration' not in r else [self.u.text(dict(src=x['src']))])]
                    nm = w[0] if w else ''
                    if re.search(r'\b%s\b[^\n]*:=' % re.escape(nm), text):
                        old = self.env[x['declaration']]
                        cs = 'extcodesize' in text
                        self.env[x['declaration']] = V(ref=str(self.new('U:asm'))) if old.ref else V(self.new('S:code' if cs else 'U:asm'))
