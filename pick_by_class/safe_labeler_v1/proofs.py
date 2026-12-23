"""SAFE by listing every place where the class can occur (PREREG_round2_2026-12-23.md): Reentrancy, IntegerOU, DoS. Typed AST only, nothing learned, nothing run.

  U = Unit(ast, source, version);  for each entry function:  verdict(U, contract, function) -> {class: (True | False | None, reasons)}
True = every place was judged safe, False = in the population but some place is not understood or not safe ("do not know", never "vulnerable"), None = not in the population.
"""
import re

walk_skip = ('typeDescriptions', 'src', 'argumentTypes', 'overloadedDeclarations')
ERC20_OUT = {'transfer', 'transferFrom', 'approve', 'increaseAllowance', 'decreaseAllowance', 'burn', 'burnFrom', 'sync'}
SAFE_LIB = {'safeTransfer', 'safeTransferFrom', 'safeApprove', 'safeIncreaseAllowance', 'safeDecreaseAllowance', 'forceApprove'}
TO_ARG = {'swapExactTokensForETHSupportingFeeOnTransferTokens': 3, 'swapExactTokensForETH': 3, 'addLiquidityETH': 4, 'swapExactTokensForTokensSupportingFeeOnTransferTokens': 3, 'swapExactTokensForTokens': 3}
MAX = 1 << 256
TRUSTED = 1 << 96                      # a number that only the owner can set; the definition leaves operands of trusted people out


class Unknown(Exception): pass


def walk(n):
    if isinstance(n, dict):
        if 'nodeType' in n: yield n
        for k, v in n.items():
            if k not in walk_skip and isinstance(v, (dict, list)): yield from walk(v)
    elif isinstance(n, list):
        for x in n: yield from walk(x)


ts = lambda n: ((n or {}).get('typeDescriptions') or {}).get('typeString') or ''
pos = lambda n: int(n['src'].split(':')[0])
end = lambda n: sum(map(int, n['src'].split(':')[:2]))


def strip(e):
    while isinstance(e, dict) and e.get('nodeType') == 'TupleExpression' and len(e.get('components') or []) == 1: e = e['components'][0]
    return e or {}


def uncast(e):
    e = strip(e)
    while e.get('nodeType') == 'FunctionCall' and e.get('kind') == 'typeConversion' and e.get('arguments'): e = strip(e['arguments'][0])
    return e


def callee(c):
    """the called expression under {value: ..}, .value(..) and .gas(..), and whether ether is sent"""
    e, value = strip(c.get('expression')), False
    while True:
        if e.get('nodeType') == 'FunctionCallOptions': value |= 'value' in (e.get('names') or []); e = strip(e['expression'])
        elif e.get('nodeType') == 'FunctionCall' and strip(e.get('expression')).get('memberName') in ('value', 'gas') and 'function' in ts(strip(e['expression']).get('expression')):
            value |= strip(e['expression'])['memberName'] == 'value'; e = strip(strip(e['expression'])['expression'])
        else: return e, value


def width(t):
    m = re.match(r'(u?)int(\d*)\b', t)
    return (m[1] == 'u', int(m[2] or 256)) if m and not t.startswith('int_const') else None


def ident(e): return e.get('referencedDeclaration') if e.get('nodeType') == 'Identifier' else None


def reverts(b):
    s = b.get('statements') if (b or {}).get('nodeType') == 'Block' else [b] if b else []
    if not s: return False
    x = s[-1]
    if x.get('nodeType') in ('Throw', 'RevertStatement'): return True
    c = x.get('expression') or {}
    return x.get('nodeType') == 'ExpressionStatement' and c.get('nodeType') == 'FunctionCall' and (c.get('expression') or {}).get('name') == 'revert'


leaves_ = lambda b: reverts(b) or bool(b) and ((b.get('statements') or [None])[-1] if b.get('nodeType') == 'Block' else b or {} ) is not None and ((b.get('statements') or [{}])[-1] if b.get('nodeType') == 'Block' else b).get('nodeType') == 'Return'


def conj(e, neg=False):
    """conjuncts that hold when e is true (or false, if neg)"""
    e = strip(e); op = e.get('operator')
    if e.get('nodeType') == 'UnaryOperation' and op == '!': return conj(e['subExpression'], not neg)
    if e.get('nodeType') == 'BinaryOperation' and op == ('||' if neg else '&&'): return conj(e['leftExpression'], neg) + conj(e['rightExpression'], neg)
    return [(e, neg)]


class Unit:
    def __init__(self, ast, src, version):
        self.raw, self.version = src.encode('utf-8', 'replace'), version
        self.cons = {c['id']: c for c in ast['nodes'] if c.get('nodeType') == 'ContractDefinition'}
        self.names = {c['name'] for c in self.cons.values()}
        self.free = {f['id']: f for f in ast['nodes'] if f.get('nodeType') == 'FunctionDefinition'}
        self.owner, self.decl, self.scope = {}, {}, {}
        for c in self.cons.values():
            for n in c['nodes']:
                self.owner[n['id']] = c
                if n.get('nodeType') in ('FunctionDefinition', 'ModifierDefinition'): self.decl[n['id']] = n
        self.decl.update(self.free)
        self.var = {n['id']: n for n in walk(ast) if n['nodeType'] == 'VariableDeclaration'}
        self.members = {m['id']: s for s in walk(ast) if s['nodeType'] == 'StructDefinition' for m in s.get('members') or []}

    def text(self, n): return re.sub(r'\s+', '', re.sub(r'//[^\n]*|/\*.*?\*/', '', self.raw[pos(n):end(n)].decode('utf-8', 'replace'), flags=re.S))


class Leaf:
    """One contract with everything it inherits."""
    def __init__(self, u, con):
        self.u, self.con = u, con; self.chain = [u.cons[i] for i in con['linearizedBaseContracts'] if i in u.cons]
        self.complete = len(self.chain) == len(con['linearizedBaseContracts'])
        self.state = {n['id']: n for c in self.chain for n in c['nodes'] if n.get('nodeType') == 'VariableDeclaration'}
        self.impl = {}
        for c in self.chain:
            for n in c['nodes']:
                if n.get('nodeType') in ('FunctionDefinition', 'ModifierDefinition') and n.get('body'): self.impl.setdefault(self.key(n), n)
        self.entries = [f for f in self.impl.values() if f['nodeType'] == 'FunctionDefinition' and f.get('visibility') in ('public', 'external') and not self.ctor(f)]
        self.memo, self.fix, self.rw = {}, {}, {}

    def ctor(self, f): return f.get('kind') == 'constructor' or f.get('isConstructor') or f.get('name') and f['name'] == self.u.owner.get(f['id'], {}).get('name') and self.u.version < (0, 5, 0)

    def key(self, n): return n['nodeType'][0], n.get('name') or n.get('kind') or '', tuple(ts(p) for p in ((n.get('parameters') or {}).get('parameters') or [])) if n['nodeType'][0] == 'F' else ()

    def resolve(self, i, sup=False):
        d = self.u.decl.get(i)
        if d is None: return None
        if sup or self.u.owner.get(i, {}).get('contractKind') == 'library' or i in self.u.free: return d if d.get('body') else None
        return self.impl.get(self.key(d))

    def inner(self, f):
        """functions and modifiers that f uses directly"""
        out = []
        for m in f.get('modifiers') or []:
            i = (m.get('modifierName') or {}).get('referencedDeclaration')
            if i in self.u.cons: continue
            out.append(self.resolve(i))
        for c in walk(f.get('body')):
            if c['nodeType'] == 'FunctionCall' and c.get('kind') != 'typeConversion':
                e, _ = callee(c); i = e.get('referencedDeclaration')
                if i in self.u.decl and ' external' not in ts(e): out.append(self.resolve(i, (e.get('expression') or {}).get('name') == 'super'))
        return out

    def reach(self, f):
        if f['id'] not in self.memo:
            got, todo = {f['id']: f}, [f]
            while todo:
                for g in self.inner(todo.pop()):
                    if g is None: got[None] = None
                    elif g['id'] not in got: got[g['id']] = g; todo.append(g)
            self.memo[f['id']] = got
        return self.memo[f['id']]

    def root(self, e):
        """state variable under an lvalue; a local storage pointer gives the variable it points to, or 'ptr' """
        e = strip(e)
        while e.get('nodeType') in ('IndexAccess', 'MemberAccess', 'TupleExpression', 'IndexRangeAccess'): e = strip(e.get('baseExpression') or e.get('expression') or {})
        i = ident(e)
        if i in self.state: return i
        v = self.u.var.get(i)
        if v is not None and v.get('storageLocation') == 'storage' or v is not None and 'storage' in ts(v): return 'ptr:' + re.sub(r' storage.*', '', ts(v))
        if e.get('nodeType') == 'FunctionCall': return 'ptr:?'
        return None

    def writes(self, n):
        """[(root, lvalue)] written by this node itself"""
        t = n['nodeType']
        if t == 'Assignment': l = strip(n['leftHandSide']); ls = [strip(x) for x in l.get('components') or [] if x] if l.get('nodeType') == 'TupleExpression' else [l]
        elif t == 'UnaryOperation' and n.get('operator') in ('++', '--', 'delete'): ls = [strip(n['subExpression'])]
        elif t == 'FunctionCall' and strip(n.get('expression')).get('memberName') in ('push', 'pop') and ' external' not in ts(strip(n['expression'])): ls = [strip(strip(n['expression'])['expression'])]
        else: return []
        out = [(self.root(l), l) for l in ls]
        return [(r, l) for r, l in out if r is not None and not (l.get('nodeType') == 'Identifier' and str(r).startswith('ptr'))]

    def same(self, a, b):
        """may two roots be the same storage? a pointer may be any variable that holds its type"""
        if a == b: return True
        for x, y in ((a, b), (b, a)):
            if isinstance(x, str): return isinstance(y, str) and (x == y or '?' in x + y) or not isinstance(y, str) and (x == 'ptr:?' or x[4:].replace('struct ', '') in ts(self.state[y]))
        return False

    def touched(self, f):
        """(roots read or written, roots written) by f and everything it uses"""
        if f['id'] not in self.rw:
            r, w = set(), set()
            for g in self.reach(f).values():
                for n in walk(g and g.get('body')):
                    w |= {x for x, _ in self.writes(n)}
                    if ident(n) in self.state: r.add(ident(n))
                    elif n['nodeType'] in ('MemberAccess', 'IndexAccess') and str(self.root(n)).startswith('ptr'): r.add(self.root(n))
            self.rw[f['id']] = (r | w, w)
        return self.rw[f['id']]

    def is_sender(self, e):
        e = uncast(e)
        if e.get('nodeType') == 'MemberAccess' and e.get('memberName') == 'sender' and strip(e['expression']).get('name') == 'msg': return True
        return e.get('nodeType') == 'FunctionCall' and callee(e)[0].get('name') in ('_msgSender', 'msgSender') and not e.get('arguments')

    def checks(self, g):
        """conditions that must hold for g to finish: top-level require / if-revert, also in the modifiers and in a called check function"""
        for m in g.get('modifiers') or []:
            d = self.resolve((m.get('modifierName') or {}).get('referencedDeclaration'))
            if d is not None: yield from self.checks(d)
        for s in (g.get('body') or {}).get('statements') or []:
            if s.get('nodeType') == 'IfStatement' and reverts(s.get('trueBody')): yield from conj(s['condition'], True)
            if g['nodeType'] == 'ModifierDefinition' and s.get('nodeType') == 'IfStatement' and any(x['nodeType'] == 'PlaceholderStatement' for x in walk(s['trueBody'])) and not s.get('falseBody'): yield from conj(s['condition'])
            c = s.get('expression') or {}
            if s.get('nodeType') == 'ExpressionStatement' and c.get('nodeType') == 'FunctionCall':
                e = strip(c.get('expression'))
                if e.get('name') in ('require', 'assert') and c.get('arguments'): yield from conj(c['arguments'][0])
                elif e.get('nodeType') == 'Identifier' and e.get('name', '').lstrip('_').lower().startswith(('check', 'only', 'require', 'auth', 'enforce')):
                    d = self.resolve(e.get('referencedDeclaration'))
                    if d is not None and d is not g: yield from self.checks(d)

    def admin(self, f):
        """only a stored address, or an address with a stored role, can finish f"""
        for e, neg in self.checks(f):
            n = e.get('nodeType')
            if n == 'BinaryOperation' and e['operator'] == ('!=' if neg else '=='):
                for a, b in ((e['leftExpression'], e['rightExpression']), (e['rightExpression'], e['leftExpression'])):
                    b = uncast(b)
                    if self.is_sender(a) and (ident(b) in self.state or b.get('nodeType') == 'Literal' or b.get('nodeType') == 'FunctionCall' and not b.get('arguments')): return True
            if not neg and n == 'IndexAccess' and self.is_sender(e.get('indexExpression')) and ts(e) == 'bool' and all(self.admin(g) for g in self.entries if self.root(e) in self.touched(g)[1] and g is not f): return True
            if not neg and n == 'FunctionCall' and callee(e)[0].get('name') in ('isOwner', 'hasRole', '_isOwner', 'isAuthorized') : return True
        return any((m.get('modifierName') or {}).get('name') == 'initializer' for m in f.get('modifiers') or [])

    def fixed(self, i):
        """state variable i is a constant, or set only by the constructor or by functions for the owner"""
        if i not in self.fix:
            v = self.state[i]; self.fix[i] = False
            self.fix[i] = bool(v.get('constant') or v.get('mutability') == 'immutable') or all(self.admin(f) for f in self.entries if any(self.same(i, w) for w in self.touched(f)[1]))
        return self.fix[i]

    def member_fixed(self, m):
        """struct member with declaration m is written only by the constructor or by functions for the owner"""
        if ('m', m) not in self.fix:
            s = self.u.members[m]; name = self.u.var[m]['name']; self.fix['m', m] = True; ok = True
            for f in self.entries:
                hit = False
                for g in self.reach(f).values():
                    for n in walk(g and g.get('body')):
                        if n['nodeType'] == 'FunctionCall' and n.get('kind') == 'structConstructorCall' and strip(n['expression']).get('referencedDeclaration') == s['id']: hit = True
                        if n['nodeType'] == 'MemberAccess' and n.get('memberName') == name and n.get('referencedDeclaration') in (m, None) and any(l is x for q in walk(g['body']) for _, x in self.writes(q) for l in [n]): hit = True
                if hit and not self.admin(f): ok = False; break
            self.fix['m', m] = ok
        return self.fix['m', m]

    def conserved(self, r):
        """nobody but the owner can add to table r without taking the same from it"""
        if ('sum', r) not in self.fix:
            ok = True
            for f in self.entries if r in self.state else ():
                if self.admin(f): continue
                for g in self.reach(f).values():
                    W = [(n, l) for n in walk(g and g.get('body')) for x, l in self.writes(n) if self.same(x, r)]
                    adds = [n for n, _ in W if n['nodeType'] == 'Assignment' and (n['operator'] == '+=' or n['operator'] == '=' and any(m['nodeType'] == 'BinaryOperation' and m['operator'] == '+' for m in walk(n['rightHandSide'])))]
                    takes = [n for n, _ in W if n['nodeType'] == 'Assignment' and n['operator'] == '-=']
                    if len(adds) > len(takes): ok = False
            self.fix['sum', r] = ok
        return self.fix['sum', r]

    # ---- locks
    def const(self, e):
        e = strip(e)
        if e.get('nodeType') == 'Literal': return e.get('value')
        v = self.u.var.get(ident(e))
        if v is not None and v.get('constant') and v.get('value'): return self.const(v['value'])
        return None

    def lock(self, m):
        """state variable that modifier m checks, sets before the body and releases after it"""
        flat = []
        def go(b):
            for s in (b or {}).get('statements') or []:
                c = strip(s.get('expression') or {})
                if s['nodeType'] == 'ExpressionStatement' and c.get('nodeType') == 'FunctionCall' and not c.get('arguments'):
                    d = self.resolve(callee(c)[0].get('referencedDeclaration'))
                    if d is not None and len(flat) < 30: go(d['body']); continue
                flat.append(s)
        go(m.get('body')); k = next((i for i, s in enumerate(flat) if s['nodeType'] == 'PlaceholderStatement'), None)
        if k is None: return None
        def sets(ss):
            for s in ss:
                a = strip(s.get('expression') or {})
                if s['nodeType'] == 'ExpressionStatement' and a.get('nodeType') == 'Assignment' and a['operator'] == '=' and ident(strip(a['leftHandSide'])) in self.state: yield ident(strip(a['leftHandSide'])), self.const(a['rightHandSide'])
        after = {v for v, _ in sets(flat[k + 1:])}
        conds = [c for s in flat[:k] for c in (conj(s['condition'], True) if s['nodeType'] == 'IfStatement' and reverts(s.get('trueBody')) else
                                               conj(s['expression']['arguments'][0]) if s['nodeType'] == 'ExpressionStatement' and strip(s['expression'].get('expression') or {}).get('name') in ('require', 'assert') else [])]
        for v, val in sets(flat[:k]):
            if val is None or v not in after: continue
            for e, neg in conds:
                holds = None                                                     # does the check pass again while the lock is held?
                if ident(e) == v: holds = val == 'true'
                elif e.get('nodeType') == 'BinaryOperation' and e['operator'] in ('==', '!='):
                    l, r = strip(e['leftExpression']), strip(e['rightExpression']); o = r if ident(l) == v else l if ident(r) == v else None
                    if o is not None and self.const(o) is not None: holds = (self.const(o) == val) == (e['operator'] == '==')
                if holds is not None and holds == neg and not self.set_elsewhere(v, m): return v
        return None

    def set_elsewhere(self, v, m):
        inside = {id(n) for g in self.reach(m).values() for n in walk(g and g.get('body'))}
        return any(r == v and id(n) not in inside for f in self.impl.values() if not self.ctor(f) and 'init' not in (f.get('name') or '').lower() for n in walk(f['body']) for r, _ in self.writes(n))

    def locks(self, f):
        out = set()
        for m in f.get('modifiers') or []:
            d = self.resolve((m.get('modifierName') or {}).get('referencedDeclaration'))
            if d is not None and d['nodeType'] == 'ModifierDefinition': out.add(self.lock(d))
        return out - {None}


class Flow:
    """Events of one entry function in execution order, everything inlined. A loop body is read twice."""
    def __init__(self, leaf, f):
        self.l, self.u, self.ev, self.stack, self.loops = leaf, leaf.u, [], [], []
        self.call(f, {p['id']: frozenset(['param']) for p in f['parameters']['parameters']})

    def call(self, f, env):
        if f is None: raise Unknown('no body')
        if f['id'] in self.stack or len(self.stack) > 14 or len(self.ev) > 4000: raise Unknown('recursion or size')
        self.stack.append(f['id']); env = dict(env); mods = []
        for m in f.get('modifiers') or []:
            i = (m.get('modifierName') or {}).get('referencedDeclaration')
            if i in self.u.cons: continue
            d = self.l.resolve(i)
            if d is None: raise Unknown('modifier')
            args = [self.val(a, env) for a in m.get('arguments') or []]
            mods.append((d, {p['id']: a for p, a in zip((d.get('parameters') or {}).get('parameters') or [], args)}))
        ret = set()
        def level(k):
            if k == len(mods): self.stmt(f['body'], env, ret, None)
            else: self.stmt(mods[k][0]['body'], mods[k][1], set(), lambda: level(k + 1))
        level(0)
        for p in (f.get('returnParameters') or {}).get('parameters') or []:
            if p.get('name'): ret |= env.get(p['id'], frozenset())
        self.stack.pop(); return frozenset(ret)

    def stmt(self, s, env, ret, hole):
        if not s: return
        t = s['nodeType']
        if t in ('Block', 'UncheckedBlock'):
            for x in s.get('statements') or []: self.stmt(x, env, ret, hole)
        elif t == 'PlaceholderStatement': hole and hole()
        elif t == 'IfStatement': self.val(s['condition'], env); self.ev.append(('cond', s['condition'])); self.stmt(s['trueBody'], env, ret, hole); self.stmt(s.get('falseBody'), env, ret, hole)
        elif t in ('ForStatement', 'WhileStatement', 'DoWhileStatement'):
            self.ev.append(('loop', s)); self.stmt(s.get('initializationExpression'), env, ret, hole)
            for _ in range(2):
                s.get('condition') and self.val(s['condition'], env); self.stmt(s.get('body'), env, ret, hole); self.stmt(s.get('loopExpression'), env, ret, hole)
        elif t == 'VariableDeclarationStatement':
            v = self.val(s.get('initialValue'), env) if s.get('initialValue') else frozenset(['const'])
            for d in s.get('declarations') or []:
                if d: env[d['id']] = v
        elif t == 'Return': ret |= self.val(s.get('expression'), env) if s.get('expression') else set()
        elif t == 'ExpressionStatement': self.val(s['expression'], env)
        elif t == 'InlineAssembly':
            code = self.u.raw[pos(s):end(s)].decode('utf-8', 'replace')
            if re.search(r'\b(sstore|tstore|call|callcode|delegatecall|staticcall|create2?|selfdestruct)\b', code): raise Unknown('assembly')
            self.ev.append(('asm', s))
        elif t == 'TryStatement':
            self.val(s['externalCall'], env)
            for c in s.get('clauses') or []: self.stmt(c.get('block'), env, ret, hole)
        elif t in ('EmitStatement',): [self.val(a, env) for a in (s.get('eventCall') or {}).get('arguments') or []]
        elif t in ('Continue', 'Break', 'Throw', 'RevertStatement'): pass
        else: raise Unknown(t)

    def val(self, e, env):
        """sources of e: sender, origin, param, value, self, fixed, const, state, ext, other; adds the events on the way"""
        e = strip(e); t = e.get('nodeType'); V = lambda x: self.val(x, env)
        if not t: return frozenset()
        if t == 'Literal' or t == 'ElementaryTypeNameExpression' or t == 'NewExpression': return frozenset(['const'])
        if t == 'Identifier':
            i = ident(e)
            if i in env: return env[i]
            if i in self.l.state:
                self.ev.append(('read', i)); return frozenset(['fixed' if self.l.fixed(i) else 'state'])
            if e.get('name') == 'this': return frozenset(['self'])
            v = self.u.var.get(i)
            if v is not None and v.get('constant'): return frozenset(['const'])
            return frozenset(['other'])
        if t == 'MemberAccess':
            b = strip(e['expression'])
            if b.get('name') == 'msg': return frozenset([{'sender': 'sender', 'value': 'value'}.get(e['memberName'], 'param')])
            if b.get('name') in ('block', 'tx', 'abi', 'type'): return frozenset(['origin' if e['memberName'] == 'origin' else 'env'])
            v = V(b)
            if str(self.l.root(e)).startswith('ptr'): self.ev.append(('read', self.l.root(e)))
            if e['memberName'] == 'balance' and ts(b).startswith(('address', 'contract')): self.ev.append(('balance', e)); return frozenset(['balance'])
            m = e.get('referencedDeclaration')
            if m is None and 'struct ' in ts(b):
                m = next((i for i, s in self.u.members.items() if self.u.var[i]['name'] == e['memberName'] and re.search(r'struct (\w+\.)?%s\b' % re.escape(s['name']), ts(b))), None)
            if m in self.u.members and v and v <= {'state', 'fixed'}: return frozenset(['fixed' if self.l.member_fixed(m) else 'state'])      # a struct in storage, not one the caller built
            return v
        if t == 'IndexAccess':
            if str(self.l.root(e)).startswith('ptr'): self.ev.append(('read', self.l.root(e)))
            b, _ = V(e['baseExpression']), e.get('indexExpression') and V(e['indexExpression']); return b
        if t == 'Assignment':
            v = V(e['rightHandSide']); l = strip(e['leftHandSide']); parts = [strip(x) for x in l.get('components') or [] if x] if l.get('nodeType') == 'TupleExpression' else [l]
            for p in parts:
                if ident(p) in env: env[ident(p)] = v | (env[ident(p)] if e['operator'] != '=' or self.loops else frozenset()) | env[ident(p)] - {'const'}
                elif p.get('nodeType') != 'Identifier':
                    V(p); b = p
                    while b.get('nodeType') in ('IndexAccess', 'MemberAccess'): b = strip(b.get('baseExpression') or b.get('expression'))
                    if ident(b) in env and self.l.root(p) is None: env[ident(b)] = env[ident(b)] | v
            for r, x in self.l.writes(e): self.ev.append(('write', r, e))
            return v
        if t == 'UnaryOperation':
            v = V(e['subExpression'])
            for r, x in self.l.writes(e): self.ev.append(('write', r, e))
            return v
        if t == 'Conditional': return V(e['condition']) and frozenset() | V(e['trueExpression']) | V(e['falseExpression'])
        if t == 'FunctionCall': return self.fcall(e, env)
        if t == 'FunctionCallOptions': raise Unknown('call options')
        if t in ('BinaryOperation', 'TupleExpression', 'IndexRangeAccess'):
            out = frozenset()
            for k in ('leftExpression', 'rightExpression', 'baseExpression'): out |= V(e[k]) if e.get(k) else frozenset()
            for x in e.get('components') or []: out |= V(x) if x else frozenset()
            return out
        raise Unknown(t)

    def fcall(self, c, env):
        V = lambda x: self.val(x, env); args = [V(a) for a in c.get('arguments') or []]; every = frozenset().union(*args) if args else frozenset()
        if c.get('kind') == 'typeConversion': return every
        if c.get('kind') == 'structConstructorCall': return every
        e, value = callee(c); t = ts(e); name = e.get('memberName') or e.get('name'); base = strip(e.get('expression') or {}); add = self.ev.append
        for o in walk(c.get('expression')):                                      # value and gas expressions
            if o['nodeType'] == 'FunctionCallOptions': [V(x) for x in o.get('options') or []]
            if o['nodeType'] == 'FunctionCall' and strip(o.get('expression')).get('memberName') in ('value', 'gas'): [V(x) for x in o.get('arguments') or []]
        if e.get('nodeType') == 'NewExpression':
            if 'contract' in ts(c): raise Unknown('new')
            return frozenset(['const'])
        i = e.get('referencedDeclaration')
        if e.get('nodeType') == 'MemberAccess' and ts(base).startswith('address') and name in ('transfer', 'send') and ' external' not in t:
            add(('call', '2300', V(base), c)); return frozenset(['ext'])
        if e.get('nodeType') == 'MemberAccess' and ts(base).startswith(('address', 'contract')) and name in ('call', 'staticcall') and ' external' not in t:
            add(('view' if name == 'staticcall' else 'call', 'low', V(base), c)); return frozenset(['ext'])
        if name in ('delegatecall', 'callcode', 'selfdestruct', 'suicide'): raise Unknown(name)
        if ' external' in t or t.startswith('function') and base.get('name') == 'this':
            if self.u.owner.get(i, {}).get('contractKind') == 'library': raise Unknown('linked library')
            who = V(base)
            if who == {'self'}: raise Unknown('calls itself')
            if re.search(r'\b(view|pure|constant)\b', t.split(' returns')[0]): add(('view', name, who, c))
            else: add(('call', name, who, c, args))
            return frozenset(['ext'])
        if e.get('nodeType') == 'MemberAccess' and name in ('push', 'pop'):
            V(base)
            for r, _ in self.l.writes(c): add(('write', r, c))
            return frozenset(['other'])
        if i in self.u.decl:
            lib = self.u.owner.get(i, {}).get('contractKind') == 'library'
            bound = lib and e.get('nodeType') == 'MemberAccess' and base.get('name') not in self.u.names
            full = ([V(base)] if bound else []) + args
            if lib and name in SAFE_LIB and full:
                add(('call', 'transfer', full[0], c, args)); return frozenset(['ext'])
            d = self.l.resolve(i, base.get('name') == 'super')
            if d is None: raise Unknown('no body: ' + str(name))
            return self.call(d, {p['id']: a for p, a in zip(d['parameters']['parameters'], full)}) or every
        if e.get('nodeType') == 'Identifier' and i is not None and i < 0 or base.get('name') in ('abi', 'block', 'bytes', 'string') or name in ('require', 'assert', 'revert', 'keccak256', 'sha3', 'sha256', 'ecrecover', 'addmod', 'mulmod', 'blockhash', 'gasleft', 'ripemd160', 'concat', 'type', 'encodePacked', 'encode', 'encodeWithSelector', 'encodeWithSignature', 'decode'):
            if name in ('require', 'assert'): add(('cond', c['arguments'][0]))
            return every
        raise Unknown('call ' + str(name))


# ---- Reentrancy

def reentrancy(l, f, ev):
    lk = l.locks(f); why = set()
    W = [k for k, x in enumerate(ev) if x[0] == 'write' and x[1] not in lk]
    C = [k for k, x in enumerate(ev) if x[0] == 'call']
    if not C or not W: return None, []
    ok = True
    for k in C:
        x = ev[k]; name, who = x[1], x[2]
        if name == '2300': why.add('2300 gas'); continue
        plain = who <= {'fixed', 'const'} and who
        if plain and (name in ERC20_OUT or name == 'low'): why.add('fixed target'); continue
        if plain and name in TO_ARG and len(x) > 4 and len(x[4]) > TO_ARG[name] and x[4][TO_ARG[name]] <= {'self', 'fixed', 'const'} and not frozenset().union(*x[4]) & {'sender'}: why.add('fixed router'); continue
        after, later = {ev[j][1] for j in W if j > k}, {y[1] for y in ev[k + 1:] if y[0] == 'read'}
        inside = [g for g in l.entries if not l.admin(g) and not l.locks(g) & lk and g.get('stateMutability') not in ('view', 'pure')]      # what can run while the call is open
        steady = not any(l.same(a, b) for g in inside for b in l.touched(g)[1] for a in later)      # nothing read after the call can be changed meanwhile
        if steady and not after and not any(y[0] in ('balance', 'view') for y in ev[k + 1:]): why.add('nothing written after'); continue
        if steady and lk and not any(l.same(a, b) for g in inside for b in l.touched(g)[0] for a in after): why.add('lock'); continue
        ok = False; why.add('open: %s to %s' % (name, '+'.join(sorted(who))))
    return ok, sorted(why)


# ---- DoS

def dos(l, f, ev):
    pay = [x for x in ev if x[0] == 'call' and (x[1] == '2300' or x[1] == 'low')]
    if not pay: return None, []
    why, ok = set(), True
    def no(s):
        nonlocal ok
        ok = False; why.add(s)
    for x in ev:
        if x[0] == 'loop':
            c = strip(x[1].get('condition') or {})
            if not (c.get('nodeType') == 'BinaryOperation' and c['operator'] in ('<', '<=') and l.const(c['rightExpression']) is not None): no('loop')
        if x[0] == 'call' and x in pay and x[2] != {'sender'}: no('pays ' + '+'.join(sorted(x[2])))
        if x[0] in ('call', 'view') and x not in pay and not (x[2] and x[2] <= {'fixed', 'const'}): no('calls another contract')
        if x[0] == 'cond' and any(n['nodeType'] == 'BinaryOperation' and n['operator'] in ('==', '!=') and any(m['nodeType'] == 'MemberAccess' and m.get('memberName') == 'balance' for m in walk(n)) for n in walk(x[1])): no('balance equality')
    if not l.admin(f) and not any(x[0] == 'write' for x in ev): no('pays without a record')      # the same caller can empty the contract
    return ok, sorted(why) or ['pays the caller only']


# ---- IntegerOU

ARITH = {'+', '-', '*', '**', '<<'}


class Arith:
    """Judges every arithmetic operation of one function body by itself."""
    def __init__(self, l, g):
        self.l, self.u, self.g, self.parent = l, l.u, g, {}
        todo = [g['body']]
        while todo:
            n = todo.pop()
            for k, v in n.items():
                if k in walk_skip: continue
                for x in v if isinstance(v, list) else [v]:
                    if isinstance(x, dict) and 'nodeType' in x: self.parent[id(x)] = n; todo.append(x)
        self.nodes = list(walk(g['body'])); self.assigned = {}
        for n in self.nodes:
            t = n['nodeType']
            if t == 'Assignment': ls = [strip(n['leftHandSide'])]; ls = [strip(x) for x in ls[0].get('components') or [] if x] if ls[0].get('nodeType') == 'TupleExpression' else ls
            elif t == 'UnaryOperation' and n['operator'] in ('++', '--', 'delete'): ls = [strip(n['subExpression'])]
            else: continue
            for x in ls:
                while x.get('nodeType') in ('IndexAccess', 'MemberAccess'): x = strip(x.get('baseExpression') or x.get('expression'))
                self.assigned.setdefault(ident(x), []).append(n)
        self.facts = list(self.find())

    def up(self, n):
        while id(n) in self.parent: n = self.parent[id(n)]; yield n

    def find(self):
        """(comparison left <= right, strict, from position, to position): known to hold there"""
        for n in self.nodes:
            t = n['nodeType']; got = []; own = self.parent.get(id(n)) or {}
            block = next((x for x in self.up(n) if x['nodeType'] in ('Block', 'UncheckedBlock')), self.g['body'])
            if t == 'FunctionCall' and strip(n.get('expression')).get('name') in ('require', 'assert') and n.get('arguments'): got = [(c, end(n), end(block)) for c in conj(n['arguments'][0])]
            if t == 'IfStatement':
                got = [(c, pos(n['trueBody']), end(n['trueBody'])) for c in conj(n['condition'])]
                if n.get('falseBody'): got += [(c, pos(n['falseBody']), end(n['falseBody'])) for c in conj(n['condition'], True)]
                if leaves_(n['trueBody']): got += [(c, end(n), end(block)) for c in conj(n['condition'], True)]
            if t in ('ForStatement', 'WhileStatement') and n.get('condition'): got = [(c, pos(n['condition']), end(n)) for c in conj(n['condition'])]
            if t == 'Conditional': got = [(c, pos(n['trueExpression']), end(n['trueExpression'])) for c in conj(n['condition'])] + [(c, pos(n['falseExpression']), end(n['falseExpression'])) for c in conj(n['condition'], True)]
            for (e, neg), a, b in got:
                if e.get('nodeType') != 'BinaryOperation' or e['operator'] not in ('<', '<=', '>', '>=', '==', '!='): continue
                o, x, y = e['operator'], strip(e['leftExpression']), strip(e['rightExpression'])
                if neg: o = {'<': '>=', '<=': '>', '>': '<=', '>=': '<', '==': '!=', '!=': '=='}[o]
                if o in ('>', '>='): x, y, o = y, x, o.replace('>', '<')
                yield (x, y, o, a, b, n)

    def stable(self, exprs, a, b, but=None):
        """nothing in exprs is changed between positions a and b"""
        ids, state = set(), False
        for e in exprs:
            for n in walk(e):
                if n['nodeType'] == 'Identifier': ids.add(n.get('referencedDeclaration')); state |= n.get('referencedDeclaration') in self.l.state or 'storage' in ts(self.u.var.get(n.get('referencedDeclaration')))
                if n['nodeType'] == 'FunctionCall' and n.get('kind') != 'typeConversion': state = True
        for i in ids:
            if any(a <= pos(n) < b and n is not but for n in self.assigned.get(i, [])): return False
        if state:
            for n in self.nodes:
                if not a <= pos(n) < b: continue
                if n is not but and n['nodeType'] in ('Assignment', 'UnaryOperation') and any(str(r).startswith('ptr') for r, _ in self.l.writes(n)): return False
                if n['nodeType'] == 'FunctionCall' and n.get('kind') == 'functionCall':
                    e, _ = callee(n); t = ts(e)
                    if e.get('name') in ('require', 'assert', 'revert', 'keccak256') or re.search(r'\b(view|pure)\b', t.split(' returns')[0]) or self.parent.get(id(n), {}).get('nodeType') == 'EmitStatement' or e.get('memberName') in ('transfer', 'send') and ' external' not in t: continue
                    return False
        return True

    def le(self, a, b, at, but=None):
        """a <= b is known at position `at`"""
        A, B = self.u.text(strip(a)), self.u.text(strip(b))
        for x, y, o, s, e, _ in self.facts:
            if o in ('<', '<=', '==') and s <= at < e and (self.u.text(x) == A and self.u.text(y) == B or o == '==' and self.u.text(x) == B and self.u.text(y) == A) and self.stable([a, b], s, at, but): return True
        return False

    def ub(self, e, at, depth=0):
        """an upper bound of unsigned e, or None"""
        e = strip(e); t = e.get('nodeType'); w = width(ts(e)); lim = (1 << w[1]) - 1 if w and w[0] else None
        if depth > 8: return None
        best = lim if lim is not None and w[1] < 256 else None; R = lambda x: self.ub(x, at, depth + 1)
        def low(v):
            nonlocal best
            if v is not None and (best is None or v < best): best = v
        m = re.match(r'int_const (\d+)$', ts(e))
        if m: return int(m[1])
        if t == 'Literal' and re.fullmatch(r'\d+', str(e.get('value') or '')): 
            return int(e['value'])
        i = ident(e)
        if i is not None:
            v = self.u.var.get(i)
            if e.get('name') == 'now': return 1 << 40
            if v is not None and v.get('constant') and v.get('value'): low(self.ub(v['value'], at, depth + 1))
            elif i in self.l.state and self.l.fixed(i) and lim: low(TRUSTED)
            elif v is not None and i not in self.l.state and i not in self.assigned:
                d = next((n for n in self.nodes if n['nodeType'] == 'VariableDeclarationStatement' and any(x and x['id'] == i for x in n['declarations'])), None)
                if d is not None and len(d['declarations']) == 1 and d.get('initialValue') and self.stable([d['initialValue']], end(d), at): low(R(d['initialValue']))
        if t == 'MemberAccess':
            b = strip(e['expression']).get('name'); n = e['memberName']
            if b == 'block': low(1 << 40)
            if b == 'msg' and n == 'value' or n == 'balance' and ts(strip(e['expression'])).startswith('address'): low(1 << 90)
            if n == 'length': low(1 << 64)
            if e.get('referencedDeclaration') in self.u.members and 'storage' in ts(strip(e['expression'])) and lim and self.l.member_fixed(e['referencedDeclaration']): low(TRUSTED)
        if t == 'BinaryOperation':
            o, a, b = e['operator'], e['leftExpression'], e['rightExpression']; x, y = R(a), R(b)
            if o == '/': y0 = self.l.const(b); low(x // int(y0) if x is not None and str(y0 or '').isdigit() and int(y0) else x)
            if o == '%': low(y); low(x)
            if o == '&': low(x); low(y)
            if x is not None and y is not None:
                if o == '+': low(x + y)
                if o == '*': low(x * y)
                if o == '**' and y < 300 and x < 1 << 20: low(x ** y)
                if o == '<<' and y < 256: low(x << y)
            if o == '-' and x is not None and self.le(b, a, at): low(x)
        if t == 'FunctionCall' and e.get('kind') == 'typeConversion' and e.get('arguments') and w: 
            v = width(ts(strip(e['arguments'][0])))
            if v and v[0] or ts(strip(e['arguments'][0])).startswith('int_const'): low(R(e['arguments'][0]))
        A = self.u.text(e)
        for x, y, o, s, z, _ in self.facts:
            if o in ('<', '<=', '==') and s <= at < z and self.u.text(x) == A and self.stable([e], s, at):
                y0 = self.ub(y, at, depth + 3) if self.u.text(y) != A else None; low(y0)
        return best

    def judge(self, n):
        """-> None if n is no operation that could wrap, else (safe, how)"""
        t = n['nodeType']; at = pos(n)
        if t == 'FunctionCall' and n.get('kind') == 'typeConversion' and n.get('arguments'):
            a = strip(n['arguments'][0]); w, v = width(ts(n)), width(ts(a))
            if not w or not v: return None if not (w and ts(a).startswith('int_const -')) else None
            if w[0] == v[0] and w[1] >= v[1]: return None
            if not w[0] or not v[0]: return False, 'signed cast'
            b = self.ub(a, at); return (True, 'bounded cast') if b is not None and b < 1 << w[1] else (False, 'narrowing cast')
        if t == 'BinaryOperation' and n['operator'] in ARITH: o, a, b, res = n['operator'], n['leftExpression'], n['rightExpression'], ts(n)
        elif t == 'Assignment' and n['operator'][:-1] in ARITH: o, a, b, res = n['operator'][:-1], n['leftHandSide'], n['rightHandSide'], ts(n['leftHandSide'])
        elif t == 'UnaryOperation' and n['operator'] in ('++', '--'): o, a, b, res = n['operator'][0], n['subExpression'], None, ts(n['subExpression'])
        elif t == 'UnaryOperation' and n['operator'] == '-' and not ts(n).startswith(('int_const', 'rational')): return False, 'negation'
        else: return None
        if res.startswith(('int_const', 'rational')): return None
        w = width(res)
        if not w: return False, 'type ' + res[:20]
        if not w[0]: return False, 'signed'
        lim = 1 << w[1]; one = b is None or ts(b).startswith('int_const') and (self.ub(b, at) or MAX) < 1 << 40
        if o == '+':
            if one and w[1] == 256 and ident(strip(a)) not in {p['id'] for p in self.g['parameters']['parameters']}:
                if t != 'BinaryOperation' or not self.user(a): return True, 'counter'
            if b is None:
                if any(ident(x) == ident(strip(a)) is not None and o2 in ('<', '<=') and (self.ub(y, at) or MAX) < lim and s <= at < e for x, y, o2, s, e, _ in self.facts): return True, 'counter'
                return False, 'narrow counter'
        if b is not None:
            x, y = self.ub(a, at), self.ub(b, at)
            if x is not None and y is not None:
                if o == '+' and x + y < lim or o == '*' and x * y < lim or o == '<<' and y < 256 and x << y < lim or o == '**' and x < 1 << 20 and y < 400 and x ** y < lim: return True, 'bounded'
        if o == '-':
            if b is not None and self.le(b, a, at, n): return True, 'checked'
            if one and any(o2 in ('<', '<=') and s <= at < e and self.u.text(y) == self.u.text(strip(a)) and (lambda k: k is not None and k + (o2 == '<') >= (1 if b is None else self.ub(b, at)))(self.number(x)) and self.stable([a], s, at, n) for x, y, o2, s, e, _ in self.facts): return True, 'checked'
            if one and (b is None or self.ub(b, at) == 1) and any(o2 == '!=' and s <= at < e and {self.u.text(x), self.u.text(y)} == {self.u.text(strip(a)), '0'} and self.stable([a], s, at, n) for x, y, o2, s, e, _ in self.facts): return True, 'checked'
            return False, 'subtraction'
        if o in '+*' and b is not None:
            A, B = self.u.text(strip(a)), self.u.text(strip(b)); sums = {A + o + B, B + o + A}; bare = lambda z: re.sub(r'^\((.*)\)$', r'\1', self.u.text(z))
            c = None                                                             # the local that receives the result
            p = next((q for q in self.up(n) if q['nodeType'] != 'TupleExpression'), {})
            if t == 'BinaryOperation' and p.get('nodeType') == 'VariableDeclarationStatement' and len(p['declarations']) == 1: c = p['declarations'][0]['name']
            if t == 'BinaryOperation' and p.get('nodeType') == 'Assignment' and p['operator'] == '=': c = self.u.text(strip(p['leftHandSide']))
            for x, y, o2, s, e, node in self.facts:
                if o == '+' and o2 in ('<', '<=') and self.u.text(x) in (A, B):                    # a <= a + b, or a <= c with c = a + b
                    if bare(y) in sums and (pos(y) <= at < end(y) or s <= at < e and self.stable([a, b], s, at, n)): return True, 'checked'
                    if c and self.u.text(y) == c and s > at and self.parent_block(node) is self.parent_block(n) and node['nodeType'] in ('FunctionCall', 'IfStatement') and self.stable([a, b], end(n), s, p): return True, 'checked'
                if o == '*' and o2 == '==':
                    for u, v in ((x, y), (y, x)):
                        q = strip(u)
                        if q.get('nodeType') == 'BinaryOperation' and q['operator'] == '/' and {self.u.text(strip(q['rightExpression'])), self.u.text(v)} == {A, B}:
                            num = strip(q['leftExpression'])
                            if bare(num) in sums and pos(num) <= at < end(num): return True, 'checked'
                            if c and self.u.text(num) == c and s > at and self.parent_block(node) is self.parent_block(n) and self.stable([a, b], end(n), s, p): return True, 'checked'
            if o == '*':                                                         # require(a == 0 || (c = a * b) / a == b)
                for q in self.up(n):
                    if q['nodeType'] == 'BinaryOperation' and q['operator'] == '||' and re.fullmatch(r'\(?(%s|%s)==0\|\|(\(?\w*=?|\()?.*/\(?\1\)?==(%s|%s)\)?' % (re.escape(A), re.escape(B), re.escape(A), re.escape(B)), self.u.text(q)): return True, 'checked'
            if o == '+' and t == 'Assignment':                                   # credit of what was just taken from the same table
                r = self.l.root(a)
                for m in self.nodes if self.l.conserved(r) else ():
                    if m['nodeType'] == 'Assignment' and m['operator'] == '-=' and pos(m) < at and self.l.root(m['leftHandSide']) == r and r in self.l.state and self.u.text(strip(m['rightHandSide'])) == B and self.parent_block(m) is self.parent_block(n) and self.judge(m)[0]: return True, 'moved'
        return False, {'+': 'addition', '*': 'multiplication', '**': 'power', '<<': 'shift'}[o]

    def number(self, e):
        v = self.l.const(e)
        return int(v) if v is not None and str(v).isdigit() else 0 if width(ts(e)) and width(ts(e))[0] else None

    def parent_block(self, n): return next((x for x in self.up(n) if x['nodeType'] in ('Block', 'UncheckedBlock')), None)

    def user(self, e):
        """may e hold a value close to 2^256 that a caller chose: a parameter, or anything that is not a plain counter"""
        e = strip(e); i = ident(e)
        if i in self.l.state: return False
        return self.ub(e, pos(e)) is None


def integer(l, f, cache):
    """every operation in f and in what it uses"""
    if l.u.version >= (0, 8, 0): return None, ['0.8']
    why, ok, checked, bad = set(), True, 0, set()
    for g in l.reach(f).values():
        if g is None: return False, ['no body']
        if g['id'] not in cache:
            A = Arith(l, g); cache[g['id']] = [r for n in A.nodes for r in [A.judge(n)] if r] + [(False, 'assembly') for n in A.nodes if n['nodeType'] == 'InlineAssembly' and re.search(r'\b(add|sub|mul|exp|shl|sstore)\b', l.u.raw[pos(n):end(n)].decode('utf-8', 'replace'))]
        for s, how in cache[g['id']]:
            if not s: ok = False; bad.add(how)
            elif how in ('checked', 'bounded', 'moved', 'bounded cast'): checked += 1; why.add(how)
    given = any(width(re.sub(r'\[.*', '', ts(p))) for p in f['parameters']['parameters']) or f.get('stateMutability') == 'payable'
    if not given or not checked and ok or not (checked or bad): return None, []
    return ok, sorted(bad) if bad else sorted(why)


def verdicts(ast, src, version):
    """-> rows {contract, function, fsrc, class, label, why}; a function inherited by several contracts is SAFE only if every reading says so"""
    u = Unit(ast, src, version); got = {}
    used = [c for c in u.cons.values() if c.get('contractKind') == 'contract' and c.get('fullyImplemented', True)]
    base = {b for c in used for b in c['linearizedBaseContracts'] if b != c['id']}; leaves = [c for c in used if c['id'] not in base]
    for con in leaves[:12]:
        l = Leaf(u, con); cache = {}
        for f in l.entries:
            if f.get('stateMutability') in ('view', 'pure', 'constant') or f.get('constant'): continue
            res = {}
            if not l.complete: res = {}
            else:
                try: ev = Flow(l, f).ev; why = None
                except Unknown as e: ev, why = None, str(e)
                if ev is not None: res['Reentrancy'], res['DoS'] = reentrancy(l, f, ev), dos(l, f, ev)
                res['IntegerOU'] = integer(l, f, cache)
            for c, (ok, why) in res.items():
                if ok is not None: got.setdefault((f['id'], c), []).append((ok, why, con['name']))
    out = []
    for (i, c), v in got.items():
        f = u.decl[i]; out.append(dict(contract=v[0][2], where=u.owner[i]['name'], function=f.get('name') or f.get('kind') or '', fsrc=f['src'], **{'class': c}, label='SAFE' if all(x[0] for x in v) else None,
                                       why=sorted({w for x in v for w in x[1]}), code=u.raw[pos(f):end(f)].decode('utf-8', 'replace')))
    return out
