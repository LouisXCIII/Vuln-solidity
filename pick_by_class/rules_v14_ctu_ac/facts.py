"""facts.py (2026-12-22) - typed, inter-procedural facts for CallToUnknown and AccessControl.

For every deployable contract of a file (not inherited by another contract of the file) and every public / external function the walk
inlines modifiers, internal calls and library calls, follows where each value comes from, and records each sink together with every
condition that can stop the caller before it. Nothing is decided here; `ctu_ac.py` decides.

Origin tags of a value: param (the caller chooses it), sender, origin, value, state, block, ext (another contract answered), sig
(ecrecover), hash (keccak256 / sha256), asm (inline assembly wrote it), self (this), selector (call data whose first four bytes are
not the caller's choice), asks (a contract that the caller did not choose was asked about a value of the caller, for example
registry.hasRole(role, target)), unknown. A literal has no tag.
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'rules_v13'))
from ur_typed import _only_reverts, _solc, _walk, candidate_versions                      # noqa: E402  (the same compiler front end as rule v13)

MAX_DEPTH, MAX_NODES = 10, 60000
_TOKEN_CALLS = {'transferFrom', 'transfer', 'balanceOf', 'approve', 'allowance', 'decimals', 'safeTransferFrom', 'safeTransfer',
                'safeApprove', 'forceApprove', 'deposit', 'withdraw', 'totalSupply', 'ownerOf'}
_FROM_TO = re.compile(r'function \(address(?: payable)?,address(?: payable)?,uint256(?:\[\][a-z ]*)?(?:,uint256(?:\[\][a-z ]*)?)?(?:,bytes[a-z ]*)?\)')
_EXIT = {'Return', 'Throw', 'RevertStatement', 'Break', 'Continue'}
_CMP = {'==', '!=', '<', '<=', '>', '>='}


class TooBig(Exception):
    pass


def tid(n):
    return (n.get('typeDescriptions') or {}).get('typeIdentifier') or ''


def tstr(n):
    return (n.get('typeDescriptions') or {}).get('typeString') or ''


def strip_tuple(e):
    while e and e.get('nodeType') == 'TupleExpression' and len(e.get('components') or []) == 1:
        e = e['components'][0]
    return e


def unwrap(e):
    """The expression under casts and parentheses."""
    while e:
        e = strip_tuple(e)
        if e.get('nodeType') == 'FunctionCall' and e.get('kind') == 'typeConversion' and len(e.get('arguments') or []) == 1:
            e = e['arguments'][0]
        else:
            return e


def callee(call):
    """(expression that is called, {value / gas options}) for f(..), f{value: v}(..), f.value(v).gas(g)(..)."""
    e, opts = call.get('expression') or {}, {}
    while True:
        e = strip_tuple(e)
        if e.get('nodeType') == 'FunctionCallOptions':
            opts.update(zip(e.get('names') or [], e.get('options') or []))
            e = e['expression']
        elif (e.get('nodeType') == 'FunctionCall' and e['expression'].get('nodeType') == 'MemberAccess'
              and e['expression'].get('memberName') in ('value', 'gas') and 't_function' in tid(e['expression']['expression'])):
            opts[e['expression']['memberName']] = (e.get('arguments') or [None])[0]
            e = e['expression']['expression']
        else:
            return e, opts


class Unit:
    """All contracts of one compilation, by node id."""

    def __init__(self, asts, sources):
        self.raw = [None] * len(asts)
        self.names = [None] * len(asts)
        self.contracts, self.functions, self.modifiers, self.vars, self.owner = {}, {}, {}, {}, {}
        for name, ast in asts.items():
            idx = int(ast['src'].split(':')[2])
            while len(self.raw) <= idx:
                self.raw.append(None); self.names.append(None)
            self.raw[idx], self.names[idx] = sources[name].encode('utf-8', 'replace'), name
            for n in ast.get('nodes', []):
                if n.get('nodeType') == 'FunctionDefinition':
                    self.functions[n['id']] = n
                if n.get('nodeType') != 'ContractDefinition':
                    continue
                self.contracts[n['id']] = n
                for m in n.get('nodes', []):
                    self.owner[m.get('id')] = n
                    kind = m.get('nodeType')
                    if kind == 'FunctionDefinition':
                        self.functions[m['id']] = m
                    elif kind == 'ModifierDefinition':
                        self.modifiers[m['id']] = m
                    elif kind == 'VariableDeclaration':
                        self.vars[m['id']] = m
        inherited = {b for c in self.contracts.values() for b in (c.get('linearizedBaseContracts') or [])[1:]}
        self.leaves = [c for i, c in self.contracts.items() if i not in inherited and c.get('contractKind') == 'contract'
                       and not c.get('abstract') and c.get('fullyImplemented', True)]

    def text(self, n):
        a, k, f = map(int, n['src'].split(':'))
        return self.raw[f][a:a + k].decode('utf-8', 'replace') if 0 <= f < len(self.raw) and self.raw[f] else ''

    def where(self, n):
        a, _, f = map(int, n['src'].split(':'))
        return self.names[f], self.raw[f].count(b'\n', 0, a) + 1


def params_of(fn):
    return ((fn.get('parameters') or {}).get('parameters')) or []


def signature(fn):
    return fn.get('name') or fn.get('kind') or '', tuple(tstr(p) for p in params_of(fn))


class Leaf:
    """A deployable contract with its functions and modifiers resolved through inheritance."""

    def __init__(self, unit, con):
        self.u, self.con = unit, con
        self.line = [unit.contracts[i] for i in con.get('linearizedBaseContracts') or [] if i in unit.contracts]
        self.fns, self.mods, self.state, self.exit_memo = {}, {}, {}, {}
        for c in self.line:
            for m in c.get('nodes', []):
                if m.get('nodeType') == 'FunctionDefinition' and m.get('body'):
                    self.fns.setdefault(signature(m), m)
                elif m.get('nodeType') == 'ModifierDefinition':
                    self.mods.setdefault(m['name'], m)
                elif m.get('nodeType') == 'VariableDeclaration':
                    self.state[m['id']] = m
        self.entries = [f for s, f in self.fns.items() if f.get('visibility') in ('public', 'external') and not is_constructor(f)
                        and f.get('stateMutability') not in ('view', 'pure')]

    def resolve(self, ident, exact=False):
        f = self.u.functions.get(ident)
        if f is None:
            return None
        owner = self.u.owner.get(f['id'])
        if exact or owner is None or owner.get('contractKind') == 'library':
            return f
        return self.fns.get(signature(f), f)


def is_constructor(f):
    return bool(f.get('isConstructor')) or f.get('kind') == 'constructor'


class Walk:
    """One entry function, everything inlined."""

    def __init__(self, leaf, entry):
        self.leaf, self.u, self.entry = leaf, leaf.u, entry
        self.env, self.conds, self.sinks, self.sender_uses, self.nodes = {}, [], [], [], 0
        self.ext_calls, self.stack = [], []
        self.writes, self.control, self.returned = [], [], []
        for p in params_of(entry):
            self.env[p['id']] = {'param'}
        self.side = {}                                                      # id(atoms) -> (atoms, condition, the value it must have here)
        self.checks = []                                                    # (condition, does the function go on when it is true?)
        self.function(entry, None)
        for s in self.sinks:                                                # a check that fails later undoes the sink too
            late = [c for c in self.conds if c and id(c) not in s['before']]
            s['conds'] += [a for c in late for a in c]
            s['sides'] += [self.side[id(c)][1:] for c in late if id(c) in self.side]
        self.always_reverts = self.reverts(entry)                           # a simulation: nothing it does survives

    def reverts(self, f, depth=3):
        """Is the last statement of f a revert, also through a helper that ends in one?"""
        last = ((f.get('body') or {}).get('statements') or [None])[-1]
        return self.ends(last, depth)

    def ends(self, last, depth):
        if not last:
            return False
        if last['nodeType'] in ('Block', 'UncheckedBlock'):
            return self.ends((last.get('statements') or [None])[-1], depth)
        if last['nodeType'] == 'IfStatement':
            return self.ends(last['trueBody'], depth) and self.ends(last.get('falseBody'), depth)
        if last['nodeType'] == 'InlineAssembly':
            return re.fullmatch(r'assembly\s*(\([^)]*\)\s*)?\{[^{}]*\brevert\([^{}]*\}', self.u.text(last)) is not None
        if last['nodeType'] != 'ExpressionStatement':
            return last['nodeType'] in ('Throw', 'RevertStatement')
        called = last['expression'].get('expression') or {}
        if called.get('name') == 'revert':
            return True
        g = self.leaf.resolve(called.get('referencedDeclaration')) if called.get('nodeType') == 'Identifier' and depth else None
        return bool(g) and self.reverts(g, depth - 1)

    # ---- values --------------------------------------------------------------------------------------------------------------------
    def ev(self, e):
        """Origin tags of expression e; visits the calls in it."""
        self.nodes += 1
        if self.nodes > MAX_NODES:
            raise TooBig()
        if not isinstance(e, dict):
            return set()
        t = e.get('nodeType')
        if t == 'Literal' or t == 'ElementaryTypeNameExpression' or t == 'NewExpression':
            return set()
        if t == 'Identifier':
            return self.identifier(e)
        if t == 'MemberAccess':
            return self.member(e)
        if t == 'IndexAccess':
            base, idx = self.ev(e['baseExpression']), self.ev(e.get('indexExpression'))
            if idx & {'sender', 'origin', 'unknown'}:
                self.sender_uses.append(('index', e))
            if not idx and strip_tuple(e['baseExpression']).get('nodeType') == 'IndexAccess' and tid(e['baseExpression']).startswith('t_mapping'):
                self.sender_uses.append(('consent', e))                     # allowed[from][0x0]: the holder agreed that anybody may do it
            return base | (idx if 'state' in base or idx & {'sender', 'origin', 'state', 'ext'} else set())
        if t == 'IndexRangeAccess':
            return self.ev(e['baseExpression'])
        if t == 'TupleExpression':
            return set().union(*[self.ev(c) for c in e.get('components') or [] if c] or [set()])
        if t == 'UnaryOperation':
            tags = self.ev(e['subExpression'])
            if e.get('operator') in ('++', '--', 'delete'):
                self.write(e['subExpression'], tags, e, e['operator'])
            return tags
        if t == 'BinaryOperation':
            if e['operator'] in ('&&', '||'):
                left = self.ev(e['leftExpression'])
                mark = len(self.conds)
                self.conds.append(self.atom_list(e['leftExpression'], left))
                self.must(e['leftExpression'], e['operator'] == '&&')
                right = self.ev(e['rightExpression'])
                self.conds[mark] = None                                     # the left side decides only whether the right side runs
                return left | right
            return self.ev(e['leftExpression']) | self.ev(e['rightExpression'])
        if t == 'Conditional':
            c = self.ev(e['condition'])
            mark = len(self.conds)
            self.conds.append(self.atom_list(e['condition'], c))
            self.control.append(c)                                          # `sender == owner ? ok = true : ok = false;`
            tags = self.ev(e['trueExpression']) | self.ev(e['falseExpression'])
            self.control.pop()
            self.conds[mark] = None
            return tags | c
        if t == 'Assignment':
            tags = self.ev(e['rightHandSide'])
            self.amount = self.added(e, tags)
            if e.get('operator') != '=':
                tags = tags | self.ev(e['leftHandSide'])
            self.assign(e['leftHandSide'], tags, e)
            return tags
        if t == 'FunctionCall':
            return self.call(e)
        if t == 'FunctionCallOptions':
            return self.ev(e['expression'])
        return {'unknown'}

    def identifier(self, e):
        if tid(e).startswith('t_magic'):
            return set()
        if e.get('name') == 'this':
            return {'self'}
        if e.get('name') == 'now':
            return {'block'}
        ref = e.get('referencedDeclaration')
        if ref in self.env:
            return set(self.env[ref])
        v = self.leaf.state.get(ref) or self.u.vars.get(ref)
        if v is not None:
            if v.get('constant'):
                return set()
            return {'state'}
        return {'unknown'} if 't_function' not in tid(e) and 't_type' not in tid(e) else set()

    def member(self, e):
        base, name = e['expression'], e.get('memberName')
        bt = tid(base)
        if bt == 't_magic_message':
            return {'sender': {'sender'}, 'value': {'value'}, 'data': {'param'}, 'sig': {'param'}, 'gas': set()}.get(name, {'unknown'})
        if bt == 't_magic_transaction':
            return {'origin'} if name == 'origin' else {'block'}
        if bt == 't_magic_block':
            return {'block'}
        if bt.startswith('t_magic') or bt.startswith('t_type'):
            v = self.u.vars.get(e.get('referencedDeclaration'))
            return {'state'} if v is not None and not v.get('constant') else set()
        if name == 'selector' and base.get('nodeType') == 'MemberAccess':
            return set()                                                    # token.transfer.selector is fixed by the source
        tags = self.ev(base)
        if name in ('balance', 'code', 'codehash') and re.match('t_(address|contract)', bt):
            return {'block'} | ({'code:' + t for t in tags} if name != 'balance' else set())
        return tags

    def added(self, e, tags):
        """Origin of x in `a += x`, `a = a + x`, `a = a.add(x)`, `a = add(a, x)` (the same for minus), or None."""
        if e.get('operator') in ('+=', '-='):
            return tags
        rhs, own = strip_tuple(e['rightHandSide']), re.sub(r'\s', '', self.u.text(e['leftHandSide']))
        if rhs.get('nodeType') == 'BinaryOperation' and rhs['operator'] in ('+', '-'):
            parts = [rhs['leftExpression'], rhs['rightExpression']]
        elif rhs.get('nodeType') == 'FunctionCall':
            c = callee(rhs)[0]
            parts = ([c['expression']] if c.get('nodeType') == 'MemberAccess' else []) + [a for a in rhs.get('arguments') or [] if 'literal_string' not in tstr(a)]
        else:
            return None
        rest = [p for p in parts if re.sub(r'\s', '', self.u.text(p)) != own and not tid(p).startswith('t_type')]
        return self.ev(rest[0]) if len(rest) == 1 and len(parts) > len(rest) else None

    # ---- writes --------------------------------------------------------------------------------------------------------------------
    def assign(self, lhs, tags, node):
        lhs = strip_tuple(lhs)
        if lhs is None:
            return
        if lhs['nodeType'] == 'TupleExpression':
            for c in lhs.get('components') or []:
                if c:
                    self.assign(c, tags, node)
            return
        self.write(lhs, tags, node, node.get('operator'))

    def write(self, lhs, tags, node, op):
        root = lhs = strip_tuple(lhs)
        keys = []
        while root.get('nodeType') in ('IndexAccess', 'MemberAccess'):
            if root['nodeType'] == 'IndexAccess':
                k = self.ev(root.get('indexExpression'))
                if k & {'sender', 'origin', 'unknown'}:
                    self.sender_uses.append(('index', root))
                keys.append(k)
                root = root['baseExpression']
            else:
                root = root['expression']
        ref = root.get('referencedDeclaration')
        if ref in self.leaf.state:
            self.writes.append(ref)
            self.sink('WRITE', node, var=ref, keys=keys[::-1], tags=set(tags), op=op, lhs=lhs, path=lhs is not root,
                      amount=getattr(self, 'amount', None) if node.get('nodeType') == 'Assignment' else None)
        elif ref in self.env:
            if 'state' in self.env[ref] and lhs is not root:
                self.sink('WRITE', node, var=None, keys=keys[::-1], tags=set(tags), op=op, lhs=lhs, path=True)
            else:
                self.env[ref] |= tags | self.implicit()

    def implicit(self):
        """What the enclosing `if` conditions tell: `if (msg.sender == owner) ok = true;` makes ok depend on the caller."""
        return {t for tags in self.control for t in tags if t in ('sender', 'origin', 'state', 'ext', 'sig', 'hash', 'asm', 'unknown')}

    def sink(self, kind, node, **kw):
        self.sinks.append(dict(kind=kind, node=node, conds=[a for c in self.conds if c for a in c],
                               before={id(c) for c in self.conds if c}, fn=self.stack[-1] if self.stack else self.entry,
                               ext_before=list(self.ext_calls), sides=[self.side[id(c)][1:] for c in self.conds if c and id(c) in self.side], **kw))

    def must(self, cond, value):
        """The condition pushed last holds with this value for what follows."""
        self.side[id(self.conds[-1])] = self.conds[-1], cond, value

    # ---- conditions ----------------------------------------------------------------------------------------------------------------
    def atom_list(self, e, tags=None):
        """Split a condition into atoms (node, tags, tags of the left side, tags of the right side)."""
        e = strip_tuple(e)
        if e.get('nodeType') == 'UnaryOperation' and e.get('operator') == '!':
            return self.atom_list(e['subExpression'])
        if e.get('nodeType') == 'BinaryOperation' and e['operator'] in ('&&', '||'):
            return self.atom_list(e['leftExpression']) + self.atom_list(e['rightExpression'])
        save = self.conds, self.sinks, self.ext_calls, self.writes
        self.conds, self.sinks, self.ext_calls, self.writes = [], [], [], []
        try:
            if e.get('nodeType') == 'BinaryOperation' and e['operator'] in _CMP:
                l, r = self.ev(e['leftExpression']), self.ev(e['rightExpression'])
                return [(e, l | r, l, r)]
            t = self.ev(e)
            return [(e, t, t, set())]
        finally:
            self.conds, self.sinks, self.ext_calls, self.writes = save

    # ---- calls -------------------------------------------------------------------------------------------------------------------
    def call(self, e):
        args = e.get('arguments') or []
        if e.get('kind') == 'typeConversion':
            return self.ev(args[0]) if args else set()
        if e.get('kind') == 'structConstructorCall':
            return set().union(*[self.ev(a) for a in args] or [set()])
        c, opts = callee(e)
        ct = tid(c) if c.get('nodeType') != 'NewExpression' else ''
        name = c.get('memberName') if c.get('nodeType') == 'MemberAccess' else c.get('name')
        for o in opts.values():
            self.ev(o)
        if c.get('nodeType') == 'Identifier' and name in ('require', 'assert') and args:
            tags = self.ev(args[0])
            for a in args[1:]:
                self.ev(a)
            self.conds.append(self.atom_list(args[0], tags))
            self.must(args[0], True)
            self.checks.append((args[0], True))
            return set()
        if c.get('nodeType') == 'NewExpression':
            for a in args:
                self.ev(a)
            return {'ext'} if 'contract' in tstr(c) else set()
        low = re.match(r't_function_(barecall|baredelegatecall|barecallcode|barestaticcall|bare|send|transfer)[_$]', ct)
        if low:
            base = c.get('expression') or {}
            target = self.ev(base)
            tags = [self.ev(a) for a in args]
            kind = {'bare': 'barecallcode' if name == 'callcode' else 'baredelegatecall' if name == 'delegatecall' else 'barecall'}.get(low[1], low[1])
            self.sink('LOW', e, low=kind, target=target, args=tags, target_node=base, opts=opts)
            return {'ext'}
        if re.match(r't_function_(selfdestruct)', ct) or (name in ('selfdestruct', 'suicide') and c.get('nodeType') == 'Identifier'
                                                          and (c.get('referencedDeclaration') or 0) not in self.u.functions):
            self.sink('SELFDESTRUCT', e, args=[self.ev(a) for a in args])
            return set()
        if name == 'ecrecover' or re.match(r't_function_ecrecover', ct):
            for a in args:
                self.ev(a)
            return {'sig'}
        if re.match(r't_function_(keccak256|sha3|sha256|ripemd160)', ct):
            return {'hash'} | set().union(*[self.ev(a) for a in args] or [set()])
        if re.match(r't_function_(abi|bytesconcat|stringconcat)', ct) or tid(c.get('expression') or {}) == 't_magic_abi':
            vals = [self.ev(a) for a in args]
            tags = set().union(*vals or [set()])
            if name != 'decode' and not (vals and 'param' in vals[0] and name in ('encodeWithSelector', 'encodeWithSignature', 'encodePacked', 'concat')):
                tags.add('selector')                                        # the caller does not choose the first four bytes
            return tags
        ref = c.get('referencedDeclaration')
        named = c.get('nodeType') == 'MemberAccess' and re.match(r't_(super|type\$_t_(super|contract))', tid(c.get('expression') or {}))
        f = self.leaf.resolve(ref, bool(named))                             # super.f() and Base.f() are not virtual
        external = '_external_' in ct or ct.startswith('t_function_external') or (' external' in tstr(c) and 'internal' not in tstr(c))
        if f is not None and external and (self.u.owner.get(f['id']) or {}).get('contractKind') == 'library':
            external = False                                                # a public library function runs as our own code
        if f is not None and not external and f.get('body'):
            vals = [self.ev(a) for a in args]
            nodes = list(args)
            if c.get('nodeType') == 'MemberAccess' and len(params_of(f)) == len(args) + 1:
                vals.insert(0, self.ev(c['expression'])); nodes.insert(0, c['expression'])
            if e.get('names'):
                order = [p.get('name') for p in params_of(f)]
                if set(order) == set(e['names']):
                    by = dict(zip(e['names'], zip(vals, nodes)))
                    vals, nodes = [by[n][0] for n in order], [by[n][1] for n in order]
            lib = (self.u.owner.get(f['id']) or {}).get('contractKind') == 'library'
            if lib and f.get('name') == 'safeTransferFrom' and len(vals) == 4:
                self.sink('TRANSFER_FROM', e, token=vals[0], frm=vals[1], to=vals[2], amount=vals[3], nodes=nodes)
                self.ext_calls.append(('transferFrom', set().union(*vals)))
                return set()
            if vals and re.match('_*is_?contract', f.get('name') or '', re.I):
                return {'code:' + t for v in vals for t in v}
            return self.function(f, vals)
        base = self.ev(c['expression']) if c.get('nodeType') == 'MemberAccess' else self.ev(c)
        vals = [self.ev(a) for a in args]
        if external:
            if base == {'self'} and not any(n == name for n, _ in self.leaf.fns) and not any((v.get('name') == name) for v in self.leaf.state.values()):
                self.ext_calls.append((name, {'unknown'}))                  # this contract has no such function: it runs only by delegatecall from another
            if name in ('transferFrom', 'safeTransferFrom') and len(vals) >= 3 and _FROM_TO.match(tstr(c)):
                self.sink('TRANSFER_FROM', e, token=base, frm=vals[0], to=vals[1], amount=vals[2], nodes=[c['expression']] + list(args))
            self.sink('EXTERNAL', e, name=name, target=base, args=vals)
            self.ext_calls.append((name, set().union(base, *vals)))
            asked = {'arg:' + t for v in vals for t in v}
            if 'param' not in base and 'arg:param' in asked and name not in _TOKEN_CALLS:
                asked.add('asks')
                if tid(e) == 't_tuple$__$' and re.search(r' (view|pure)\b', tstr(c)):
                    self.ext_calls.append((name, {'unknown'}))               # it returns nothing, so its only purpose is to revert
            return {'ext', 'token'} | (asked if name in ('balanceOf', 'allowance', 'ownerOf') else set()) if name in _TOKEN_CALLS else {'ext'} | asked
        if 't_function' in ct and re.search(r'(arraypush|arraypop|bytearraypush)', ct):
            if 'state' in base:
                self.write(c['expression'], set().union(*vals or [set()]), e, 'push')
            return set()
        if re.match(r't_function_(event|error|blockhash|addmod|mulmod|gasleft|revert|assert|require|creation|setgas|setvalue|log\d|metatype)', ct):
            return {'block'} if 'blockhash' in ct else set()
        if name in ('revert', 'log0', 'log1', 'log2', 'log3', 'log4', 'gasleft', 'blockhash', 'addmod', 'mulmod'):
            return {'block'} if name in ('blockhash', 'gasleft') else set().union(*vals or [set()])
        if e.get('kind') == 'functionCall' and ct.startswith('t_function_internal'):
            self.ext_calls.append((name, {'unknown', 'sender'}))             # a function pointer or a body that is not here
        return {'unknown'}

    def function(self, f, vals):
        """Inline a call. -> tags of what it returns."""
        if len(self.stack) >= MAX_DEPTH or f['id'] in [x['id'] for x in self.stack]:
            self.ext_calls.append((f.get('name'), {'unknown', 'sender'}))
            return {'unknown'}
        saved = {}
        for p, v in zip(params_of(f), vals or []):
            saved[p['id']] = self.env.get(p['id'])
            self.env[p['id']] = set(v)
        rets = ((f.get('returnParameters') or {}).get('parameters')) or []
        for r in rets:
            self.env[r['id']] = set()
        f_ret = set()
        self.stack.append(f)
        self.returned.append(f_ret)
        mark = len(self.conds)
        self.modifiers([m for m in f.get('modifiers') or []], f)
        self.returned.pop()
        self.stack.pop()
        for r in rets:
            f_ret |= self.env.get(r['id'], set())
        # conditions met inside the callee stay in force for the caller: they revert (a `return` is undone at its own `if`)
        self.conds[mark:] = [c for c in self.conds[mark:] if c is not None]
        for k, v in saved.items():
            if v is not None:
                self.env[k] = v
        return f_ret

    def modifiers(self, mods, f):
        if not mods:
            self.block(f.get('body'), None)
            return
        name = mods[0]['modifierName']
        ref = name.get('referencedDeclaration')
        m = self.u.modifiers.get(ref)
        if m is None:                                                       # a base constructor call
            if ref not in self.u.contracts:
                self.ext_calls.append((name.get('name'), {'unknown', 'sender'}))
            self.modifiers(mods[1:], f)
            return
        m = self.leaf.mods.get(m['name'], m)
        for p, a in zip(params_of(m), mods[0].get('arguments') or []):
            self.env[p['id']] = self.ev(a)
        self.block(m.get('body'), lambda: self.modifiers(mods[1:], f))

    # ---- statements --------------------------------------------------------------------------------------------------------------
    def block(self, b, rest):
        for st in (b or {}).get('statements') or []:
            self.stmt(st, rest)

    def exits(self, st):
        """Can this statement stop the function: return, revert, a check, assembly, or an internal call that contains one of them?"""
        for n in _walk(st):
            if n['nodeType'] in _EXIT or n['nodeType'] == 'InlineAssembly':
                return True
            if n['nodeType'] == 'FunctionCall' and n.get('kind') == 'functionCall':
                c = callee(n)[0]
                if c.get('name') in ('revert', 'require', 'assert'):
                    return True
                f, memo = self.leaf.resolve(c.get('referencedDeclaration')), self.leaf.exit_memo
                if f is not None and f.get('body'):
                    if f['id'] not in memo:
                        memo[f['id']] = False                               # a recursive call adds nothing
                        memo[f['id']] = any(self.exits(x) for x in f['body'].get('statements') or [] if x['nodeType'] != 'Return')
                    if memo[f['id']]:
                        return True
        return False

    def stmt(self, st, rest):
        if not st:
            return
        t = st['nodeType']
        if t == 'PlaceholderStatement':
            if rest:
                rest()
        elif t in ('Block', 'UncheckedBlock'):
            self.block(st, rest)
        elif t == 'ExpressionStatement':
            self.ev(st['expression'])
        elif t == 'VariableDeclarationStatement':
            tags = self.ev(st.get('initialValue')) if st.get('initialValue') else set()
            for d in st.get('declarations') or []:
                if d:
                    self.env[d['id']] = set(tags)
        elif t == 'IfStatement':
            tags = self.ev(st['condition'])
            atoms = self.atom_list(st['condition'], tags)
            mark = len(self.conds)
            self.conds.append(atoms)
            if _only_reverts(st['trueBody']):
                self.checks.append((st['condition'], False))
            self.control.append(tags)
            self.side[id(atoms)] = atoms, st['condition'], True
            self.stmt(st['trueBody'], rest)
            self.side[id(atoms)] = atoms, st['condition'], False
            self.stmt(st.get('falseBody'), rest)
            self.control.pop()
            stops = self.exits(st['trueBody']), bool(st.get('falseBody')) and self.exits(st['falseBody'])
            self.side[id(atoms)] = atoms, st['condition'], {(True, False): False, (False, True): True}.get(stops)
            if not any(stops):
                self.conds[mark] = None
        elif t in ('ForStatement', 'WhileStatement', 'DoWhileStatement'):
            self.stmt(st.get('initializationExpression'), rest)
            if st.get('condition'):
                self.ev(st['condition'])
                self.conds.append(self.atom_list(st['condition']))
            else:
                self.conds.append(None)
            mark = len(self.conds) - 1
            self.stmt(st['body'], rest)
            self.stmt(st.get('loopExpression'), rest)
            self.conds[mark] = None
        elif t == 'Return':
            if st.get('expression'):
                tags = self.ev(st['expression'])
                if self.returned:
                    self.returned[-1] |= tags
        elif t == 'TryStatement':
            self.ev(st['externalCall'])
            for c in st.get('clauses') or []:
                for p in ((c.get('parameters') or {}).get('parameters')) or []:
                    self.env[p['id']] = {'ext'}
                self.stmt(c['block'], rest)
        elif t == 'InlineAssembly':
            self.assembly(st)
        elif t == 'RevertStatement':
            self.ev(st.get('errorCall'))
        elif t == 'EmitStatement':
            for a in (st.get('eventCall') or {}).get('arguments') or []:
                self.ev(a)

    def assembly(self, st):
        text = self.u.text(st)
        if re.search(r'\b(caller|origin|sload|staticcall|create2?)\b', text):
            self.ext_calls.append(('assembly', {'unknown', 'sender'}))
        if re.search(r'\b(caller|origin)\b', text):
            self.sender_uses.append(('assembly', st))
        if re.search(r'\bif\b[^{}]*\{[^{}]*\brevert\b', text):              # a check written in assembly
            tags = set()
            for r in st.get('externalReferences') or []:
                for x in ([r] if 'declaration' in r else list(r.values())):
                    if isinstance(x, dict):
                        tags |= self.env.get(x.get('declaration'), set())
            if re.search(r'extcodesize\(\s*address\b', text):
                tags.add('code:self')                                       # only while the contract is constructed
            self.conds.append([(st, tags, tags, set())])
        for r in st.get('externalReferences') or []:
            for x in ([r] if 'declaration' in r else list(r.values())):
                if isinstance(x, dict) and x.get('declaration') in self.env:
                    if re.search(r'(?<![\w$.])(%s)(?:\.slot|\.offset|_slot)?\s*:=' % '|'.join(re.escape(k) for k in (r if 'declaration' not in r else {self.u.text(dict(src=x['src'])): 0})) , text):
                        self.env[x['declaration']] |= {'asm'}


def load(sources, compiler=None, remappings=(), timeout=60):
    """-> (Unit, 'ok X.Y.Z') or (None, reason)."""
    why = 'no_solc_for_pragma'
    for v in candidate_versions(sources, compiler):
        asts, why = _solc(v, sources, remappings, timeout)
        if asts:
            return Unit(asts, sources), 'ok %d.%d.%d' % v
    return None, why
