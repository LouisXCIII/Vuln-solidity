"""Mechanism features of one function, from the typed AST. No rule of ours is called and no name of a contract, function or variable is used.

A function is read together with its modifiers and the internal functions it calls (resolved in the most derived contract, 4 levels).
Every value is reduced to the kinds of source it is built from:
  sender  origin  param  value  time  selfbal  ext (result of an external call)  state-<type>  map-<index>  lit
Atoms (all start with C:, so learned_signature_v1 accepts them):
  C:cond:<sources>            a require / assert / if / ?: / loop condition uses exactly these sources
  C:cond_has:<source>         some condition uses this source
  C:write:<type>              a state variable of this type is written     (address, bool, uint, map>uint, map>bool, map>map>uint, ...)
  C:write_from:<type>:<src>   ... with a value built from <src>            C:write_op:<type>:<op>   ... with += / -= / ++ / delete
  C:index:<type>:<src>        ... at an index built from <src>
  C:write_senderkey           the written variable is compared with msg.sender, or looked up by msg.sender in a condition, in another function
  C:send_to:<src>             ether is sent to an address built from <src>  C:send_amt:<src>
  C:kill C:kill_to:<src>      selfdestruct
  C:ext  C:ext_to:<src>  C:ext_arg:<src>   external calls;  C:deleg  C:lowcall  C:asm  C:event
  C:payable C:external C:public C:addrparam C:uintparam C:noparam C:ctorlike (0.4 style, named after a contract of the same file)
  C:no:<atom>                 the atom is absent, for atoms about conditions, sends and payable
"""
import re

ENV = {('msg', 'sender'): 'sender', ('tx', 'origin'): 'origin', ('msg', 'value'): 'value', ('block', 'timestamp'): 'time', ('block', 'number'): 'time'}
ABSENT = ('cond_has:sender', 'cond_has:origin', 'cond_has:param', 'cond_has:map-sender', 'cond_has:state-bool', 'cond_has:state-address', 'cond_has:time', 'cond_has:ext',
          'cond_has:value', 'cond_has:state-uint', 'cond_any', 'ext', 'payable', 'send', 'asm', 'event', 'map-sender-sub')


def walk(n):
    if isinstance(n, dict):
        if 'nodeType' in n: yield n
        for k, v in n.items():
            if k not in ('typeDescriptions', 'src') and isinstance(v, (dict, list)): yield from walk(v)
    elif isinstance(n, list):
        for x in n: yield from walk(x)


def kind(ts):
    ts = ts or ''
    m = re.match(r'mapping\((.*?) => (.*)\)$', ts)
    if m: return 'map>' + kind(m[2])
    if ts.endswith(']') or '[' in ts and 'storage' in ts: return 'array'
    for a, b in (('address', 'address'), ('contract', 'address'), ('bool', 'bool'), ('uint', 'uint'), ('int', 'uint'), ('struct', 'struct'), ('enum', 'uint'), ('bytes', 'bytes'), ('string', 'string')):
        if ts.startswith(a): return b
    return 'other'


ts = lambda n: ((n or {}).get('typeDescriptions') or {}).get('typeString') or ''


class Leaf:
    """The most derived contract with everything it inherits."""
    def __init__(self, chain, names):
        self.chain, self.names = chain, {x.lower() for x in names}
        self.state, self.fns, self.defs = {}, {}, {}
        for c in chain:
            for n in c.get('nodes', []):
                if n.get('nodeType') == 'VariableDeclaration': self.state[n['id']] = n
                if n.get('nodeType') in ('FunctionDefinition', 'ModifierDefinition'):
                    self.defs[n['id']] = n
                    if n.get('body'): self.fns.setdefault(self.key(n), n)
        self.senderkeys = {}
        for f in self.defs.values():
            if not f.get('body'): continue
            r = Reader(self, shallow=True); r.function(f, {})
            for v in r.sender_vars: self.senderkeys.setdefault(v, set()).add(f['id'])

    def key(self, n): return n.get('name') or n.get('kind') or '', tuple(ts(p) for p in ((n.get('parameters') or {}).get('parameters') or []))

    def resolve(self, i):
        d = self.defs.get(i)
        if d is None: return None
        return self.fns.get(self.key(d)) or (d if d.get('body') else None)


class Reader:
    def __init__(self, leaf, shallow=False): self.leaf, self.shallow, self.a, self.sender_vars, self.written, self.stack = leaf, shallow, set(), set(), [], []

    def src(self, n, env):
        """Set of sources of expression n."""
        if not isinstance(n, dict): return frozenset()
        t = n.get('nodeType'); s = self.src
        if t == 'Literal': return frozenset(['lit'])
        if t == 'Identifier':
            i = n.get('referencedDeclaration')
            if n.get('name') == 'now' and i not in env and i not in self.leaf.state: return frozenset(['time'])
            if i in env: return env[i]
            if i in self.leaf.state:
                v = self.leaf.state[i]
                return frozenset(['lit']) if v.get('constant') else frozenset(['state-' + kind(ts(v))])
            return frozenset()
        if t == 'MemberAccess':
            b = n.get('expression') or {}
            if b.get('nodeType') == 'Identifier' and (b.get('name'), n.get('memberName')) in ENV: return frozenset([ENV[b['name'], n['memberName']]])
            if n.get('memberName') == 'balance' and ts(b).startswith(('address', 'contract')): return frozenset(['selfbal'])
            return s(b, env)
        if t == 'IndexAccess':
            i = s(n.get('indexExpression'), env); root = self.root(n)
            who = 'sender' if 'sender' in i else 'param' if 'param' in i else 'other'
            return frozenset(['map-' + who]) if root is not None or 'mapping' in ts(n.get('baseExpression')) else s(n.get('baseExpression'), env) | i
        if t == 'FunctionCall':
            if n.get('kind') in ('typeConversion', 'structConstructorCall'): return frozenset().union(*[s(x, env) for x in n.get('arguments') or []] or [frozenset()])
            c = n.get('expression') or {}; args = [s(x, env) for x in n.get('arguments') or []]
            while c.get('nodeType') == 'FunctionCallOptions': c = c.get('expression') or {}
            f = self.leaf.resolve(c.get('referencedDeclaration')) if c.get('nodeType') in ('Identifier', 'MemberAccess') else None
            if f is not None and f.get('nodeType') == 'FunctionDefinition':
                return self.returns(f, args) if not self.shallow or len(self.stack) < 3 else frozenset().union(*args or [frozenset()])
            ft = ts(c)
            if ' external' in ft or c.get('memberName') in ('call', 'delegatecall', 'staticcall', 'send') and 'bytes' in ft or 'returns (bool)' in ft and ' external' in ft: return frozenset(['ext'])
            base = s(c.get('expression'), env) if c.get('nodeType') == 'MemberAccess' else frozenset()       # library call x.sub(y)
            return base.union(*args) if args else base
        return frozenset().union(*[s(v, env) for k, v in n.items() if isinstance(v, dict) and 'nodeType' in v] + [s(x, env) for k, v in n.items() if isinstance(v, list) for x in v if isinstance(x, dict)] or [frozenset()])

    def returns(self, f, args):
        if f['id'] in self.stack or len(self.stack) > 5: return frozenset().union(*args or [frozenset()])
        self.stack.append(f['id'])
        env = {p['id']: a for p, a in zip(f['parameters']['parameters'], args)}
        out = frozenset().union(*[self.src(r.get('expression'), env) for r in walk(f.get('body')) if r['nodeType'] == 'Return'] or [frozenset()])
        self.stack.pop()
        return out or frozenset().union(*args or [frozenset()])

    def root(self, n):
        while isinstance(n, dict) and n.get('nodeType') in ('IndexAccess', 'MemberAccess', 'TupleExpression'):
            n = n.get('baseExpression') or n.get('expression') or (n.get('components') or [None])[0]
        i = (n or {}).get('referencedDeclaration')
        return i if (n or {}).get('nodeType') == 'Identifier' and i in self.leaf.state else None

    def cond(self, e, env):
        """One condition; && and || are split."""
        while isinstance(e, dict) and e.get('nodeType') == 'TupleExpression' and len(e.get('components') or []) == 1: e = e['components'][0]
        if isinstance(e, dict) and e.get('nodeType') == 'BinaryOperation' and e.get('operator') in ('&&', '||'):
            self.cond(e['leftExpression'], env); self.cond(e['rightExpression'], env); return
        s = self.src(e, env) - {'lit'}
        self.a.add('cond_any')
        self.a.update('cond_has:' + x for x in s)
        if len(s) <= 3: self.a.add('cond:' + '+'.join(sorted(s)))
        if {'sender', 'map-sender'} & s:
            for n in walk(e):
                i = n.get('referencedDeclaration') if n['nodeType'] == 'Identifier' else None
                if i in self.leaf.state: self.sender_vars.add(i)
                f = self.leaf.resolve(i) if i is not None else None
                if f is not None and f.get('nodeType') == 'FunctionDefinition':           # owner() == msg.sender, isOwner()
                    self.sender_vars.update(m['referencedDeclaration'] for r in walk(f['body']) if r['nodeType'] == 'Return' for m in walk(r) if m['nodeType'] == 'Identifier' and m.get('referencedDeclaration') in self.leaf.state)

    def write(self, target, value, op, env):
        for t in (target.get('components') or []) if target.get('nodeType') == 'TupleExpression' else [target]:
            if not t: continue
            root = self.root(t)
            if root is None: continue
            v = self.leaf.state[root]; k = kind(ts(v)); self.written.append(root)
            self.a.add('write:' + k)
            if op != '=': self.a.add('write_op:%s:%s' % (k, op))
            for x in value or (): self.a.add('write_from:%s:%s' % (k, x))
            n = t
            while n.get('nodeType') in ('IndexAccess', 'MemberAccess'):
                if n['nodeType'] == 'IndexAccess':
                    for x in self.src(n.get('indexExpression'), env): self.a.add('index:%s:%s' % (k, x))
                n = n.get('baseExpression') or n.get('expression') or {}
            idx = self.src(t, env)
            if 'map-sender' in idx and op in ('-=', '=') and value and ('map-sender' in value or op == '-='): self.a.add('map-sender-sub')

    def function(self, f, env):
        if f['id'] in self.stack or len(self.stack) > 6: return
        self.stack.append(f['id']); env = dict(env)
        for m in f.get('modifiers') or []:
            d = self.leaf.resolve((m.get('modifierName') or {}).get('referencedDeclaration'))
            if d is not None and d.get('nodeType') == 'ModifierDefinition':
                self.function(d, {p['id']: self.src(a, env) for p, a in zip(d['parameters']['parameters'], m.get('arguments') or [])})
        self.block(f.get('body'), env)
        self.stack.pop()

    def block(self, body, env):
        a = self.a
        for n in walk(body):
            t = n['nodeType']
            if t == 'VariableDeclarationStatement':
                s = self.src(n.get('initialValue'), env)
                for d in n.get('declarations') or []:
                    if d: env[d['id']] = s
            elif t in ('IfStatement', 'WhileStatement', 'DoWhileStatement', 'ForStatement', 'Conditional'):
                if n.get('condition'): self.cond(n['condition'], env)
            elif t == 'Assignment':
                s = self.src(n['rightHandSide'], env); l = n['leftHandSide']
                if n['operator'] != '=': s = s | self.src(l, env)
                self.write(l, s, n['operator'], env)
                for x in (l.get('components') or []) if l.get('nodeType') == 'TupleExpression' else [l]:
                    if x and x.get('nodeType') == 'Identifier' and x.get('referencedDeclaration') not in self.leaf.state: env[x['referencedDeclaration']] = env.get(x['referencedDeclaration'], frozenset()) | s
            elif t == 'UnaryOperation' and n.get('operator') in ('++', '--', 'delete'): self.write(n['subExpression'], (), n['operator'], env)
            elif t == 'EmitStatement': a.add('event')
            elif t == 'InlineAssembly': a.add('asm')
            elif t == 'FunctionCall' and n.get('kind') not in ('typeConversion', 'structConstructorCall'): self.call(n, env)

    def call(self, n, env):
        a = self.a; c = n.get('expression') or {}; opts = []
        while c.get('nodeType') == 'FunctionCallOptions': opts += c.get('options') or []; c = c.get('expression') or {}
        if c.get('nodeType') == 'FunctionCall':                                       # x.call.value(v)(..), x.f.value(v)(..)
            c2 = c.get('expression') or {}
            if c2.get('memberName') in ('value', 'gas'): opts += c.get('arguments') or []; c = c2.get('expression') or {}
        args = [self.src(x, env) for x in n.get('arguments') or []]; name = c.get('name') or c.get('memberName'); ft = ts(c)
        if c.get('nodeType') == 'Identifier' and name in ('require', 'assert') and c.get('referencedDeclaration') not in self.leaf.defs:
            if n.get('arguments'): self.cond(n['arguments'][0], env)
            return
        if c.get('nodeType') == 'Identifier' and name in ('selfdestruct', 'suicide') and c.get('referencedDeclaration') not in self.leaf.defs:
            a.add('kill'); a.update('kill_to:' + x for x in args[0] if args); return
        f = self.leaf.resolve(c.get('referencedDeclaration')) if c.get('nodeType') in ('Identifier', 'MemberAccess') else None
        if f is not None and f.get('nodeType') == 'FunctionDefinition' and ' external' not in ft:
            if not self.shallow: self.function(f, {p['id']: x for p, x in zip(f['parameters']['parameters'], args)})
            return
        if c.get('nodeType') != 'MemberAccess': return
        base = self.src(c.get('expression'), env); addr = ts(c.get('expression')).startswith('address')
        amt = frozenset().union(*[self.src(o, env) for o in opts] or [frozenset()])
        if addr and name in ('transfer', 'send') and len(args) == 1:
            a.add('send'); a.update('send_to:' + x for x in base); a.update('send_amt:' + x for x in args[0]); return
        if name in ('call', 'delegatecall', 'callcode') and addr:
            a.add('deleg' if name != 'call' else 'lowcall'); a.update('ext_to:' + x for x in base)
            if opts: a.add('send'); a.update('send_to:' + x for x in base); a.update('send_amt:' + x for x in amt)
            return
        if ' external' in ft:
            a.add('ext'); a.update('ext_to:' + x for x in base); a.update('ext_arg:' + x for y in args for x in y)


def atoms(leaf, f):
    r = Reader(leaf); ps = f['parameters']['parameters']
    r.function(f, {p['id']: frozenset(['param']) for p in ps})
    a = r.a
    if any(leaf.senderkeys.get(v, set()) - {f['id']} for v in r.written): a.add('write_senderkey')
    k = {kind(ts(p)) for p in ps}
    if 'address' in k: a.add('addrparam')
    if 'uint' in k: a.add('uintparam')
    if not ps: a.add('noparam')
    if f.get('stateMutability') == 'payable' or f.get('payable'): a.add('payable')
    a.add(f.get('visibility') or 'public')
    if (f.get('name') or '').lower() in leaf.names: a.add('ctorlike')
    a |= {'no:' + x for x in ABSENT if x not in a}
    return sorted('C:' + x for x in a)
