"""Mechanism atoms from solc's typed AST, for signature learning. No names, no lengths, no compiler version.

An atom says what the code does (compares the caller with stored data, drops the result of a call, ...). No atom is a finding of
an existing rule. Two scopes:
  function_atoms(world, fn, contract)   the function with its modifiers and the internal functions it calls (depth 4)
  site_atoms(world, fn, call)           one external call inside fn: what happens to its result, who the target is, what follows
`world` = World(list of SourceUnit ASTs of one compilation).
"""
import re

SENDER = re.compile(r'^_*msg_?sender$', re.I)
WRITE_UNARY = ('++', '--', 'delete')


def walk(n):
    stack = [n]
    while stack:
        x = stack.pop()
        if isinstance(x, dict):
            if 'nodeType' in x:
                yield x
            stack.extend(v for k, v in reversed(list(x.items())) if k != 'typeDescriptions' and isinstance(v, (dict, list)))
        else:
            stack.extend(v for v in reversed(x) if isinstance(v, (dict, list)))


def type_of(n):
    return ((n or {}).get('typeDescriptions') or {}).get('typeString') or ''


def pos(n):
    a, b = n['src'].split(':')[:2]
    return int(a), int(a) + int(b)


class World:
    def __init__(self, asts):
        self.decl, self.contract = {}, {}
        for a in asts:
            for n in a.get('nodes', []):
                self.decl[n.get('id')] = n
                if n.get('nodeType') == 'ContractDefinition':
                    self.contract[n['id']] = n
                    for m in n['nodes']:
                        self.decl[m.get('id')] = m

    def is_state(self, ref):
        return (self.decl.get(ref) or {}).get('nodeType') == 'VariableDeclaration'

    def mro(self, con):
        return [self.contract[i] for i in con.get('linearizedBaseContracts', [con['id']]) if i in self.contract]

    def dispatch(self, con, fn):
        """The override of fn that contract con really runs."""
        if fn.get('visibility') == 'private' or not fn.get('name'):
            return fn
        count = len(fn['parameters']['parameters'])
        types = [type_of(p) for p in fn['parameters']['parameters']]
        for c in self.mro(con):
            for g in c['nodes']:
                if g.get('nodeType') == fn['nodeType'] and g.get('name') == fn['name'] and g.get('body') and (
                        fn['nodeType'] == 'ModifierDefinition' or (len(g['parameters']['parameters']) == count
                                                                    and [type_of(p) for p in g['parameters']['parameters']] == types)):
                    return g
        return fn

    def closure(self, con, fn, depth=4):
        """fn, its modifiers and the internal functions / modifiers they use, resolved for contract con."""
        out, seen, todo = [], set(), [(fn, 0)]
        while todo:
            f, d = todo.pop(0)
            if id(f) in seen or not f.get('body') and f is not fn:
                continue
            seen.add(id(f)); out.append(f)
            if d >= depth:
                continue
            refs = [(m.get('modifierName') or {}).get('referencedDeclaration') for m in f.get('modifiers') or []]
            for n in walk(f.get('body') or {}):
                if n['nodeType'] == 'FunctionCall' and n.get('kind') == 'functionCall':
                    e = n['expression']
                    if e.get('nodeType') == 'FunctionCallOptions':
                        e = e['expression']
                    if e.get('nodeType') == 'Identifier':
                        refs.append(e.get('referencedDeclaration'))
                    elif e.get('nodeType') == 'MemberAccess' and ' external' not in type_of(e):
                        target = self.decl.get(e.get('referencedDeclaration'))
                        if target is not None and target.get('nodeType') == 'FunctionDefinition':
                            todo.append((target, d + 1)) if target.get('body') else None      # super.f, library, Base.f
            for r in refs:
                g = self.decl.get(r)
                if g is not None and g.get('nodeType') in ('FunctionDefinition', 'ModifierDefinition'):
                    todo.append((self.dispatch(con, g), d + 1))
        return out


def base_state(world, e):
    """(state variable id, number of [..] steps) behind an lvalue or a read such as a[b].c[d]."""
    steps = 0
    while e:
        t = e.get('nodeType')
        if t == 'IndexAccess':
            steps += 1; e = e['baseExpression']
        elif t == 'MemberAccess':
            e = e['expression']
        elif t == 'Identifier':
            r = e.get('referencedDeclaration')
            return (r, steps) if world.is_state(r) else (None, steps)
        else:
            return None, steps
    return None, steps


def is_sender(n):
    if n['nodeType'] == 'MemberAccess' and n.get('memberName') == 'sender' and n['expression'].get('name') == 'msg':
        return True
    return n['nodeType'] == 'FunctionCall' and bool(SENDER.match(n['expression'].get('name') or ''))


def conditions(f):
    for n in walk(f.get('body') or {}):
        if n['nodeType'] == 'FunctionCall' and (n.get('expression') or {}).get('name') in ('require', 'assert') and n.get('arguments'):
            yield n['arguments'][0]
        elif n['nodeType'] in ('IfStatement', 'Conditional'):
            yield n['condition']


def writes(world, f):
    """(state id, steps, operator, right side, lvalue) for every write to a state variable in f."""
    for n in walk(f.get('body') or {}):
        if n['nodeType'] == 'Assignment':
            left = n['leftHandSide']
            for x in (left.get('components') or []) if left['nodeType'] == 'TupleExpression' else [left]:
                if x:
                    s, k = base_state(world, x)
                    if s is not None:
                        yield s, k, n['operator'], n['rightHandSide'], x
        elif n['nodeType'] == 'UnaryOperation' and n.get('operator') in WRITE_UNARY:
            s, k = base_state(world, n['subExpression'])
            if s is not None:
                yield s, k, n['operator'], None, n['subExpression']


def function_atoms(world, fn, con):
    A, fs = set(), world.closure(con, fn)
    add = lambda c, name: A.add('C:' + name) if c else None
    sender_fns = {f['id'] for f in fs if any(is_sender(n) for n in walk(f.get('body') or {})) and (f.get('returnParameters') or {}).get('parameters')}
    returns_state = {f['id'] for f in fs if any(n['nodeType'] == 'Return' and n.get('expression') and any(
        x['nodeType'] == 'Identifier' and world.is_state(x.get('referencedDeclaration')) for x in walk(n['expression'])) for n in walk(f.get('body') or {}))}
    add(fn.get('visibility') in ('public', 'external'), 'entry')
    add(fn.get('stateMutability') == 'payable', 'payable')
    add(bool(fn.get('modifiers')), 'has_modifier')
    params = fn['parameters']['parameters']
    add(any(type_of(p).startswith(('address', 'contract')) for p in params), 'param_address')
    add(any(type_of(p).startswith('uint') for p in params), 'param_uint')
    param_ids = {p['id'] for f in fs for p in ((f.get('parameters') or {}).get('parameters') or [])}
    written = {}
    for f in fs:
        for s, k, op, right, left in writes(world, f):
            written.setdefault(s, set()).add(op)
            t = type_of(left)
            kind = 'address' if t.startswith(('address', 'contract')) else 'bool' if t == 'bool' else 'number' if 'int' in t[:5] else 'other'
            add(True, 'write_%s%s' % (kind, '_map' * min(k, 2)))
            add(k == 2 and op == '=', 'write_map_map_set')
            add(k >= 1 and op in ('+=', '-='), 'write_map_compound')
            if right is not None:
                add(any(x['nodeType'] == 'Identifier' and x.get('referencedDeclaration') in param_ids for x in walk(right)), 'write_%s_from_param' % kind)
                add(any(is_sender(x) for x in walk(right)), 'write_%s_from_sender' % kind)
    for f in fs:
        for n in walk(f.get('body') or {}):
            if n['nodeType'] == 'BinaryOperation' and n['operator'] in ('==', '!='):
                add(any(is_sender(x) for side in (n['leftExpression'], n['rightExpression']) if side['nodeType'] != 'IndexAccess' for x in walk(side)), 'sender_compared')
        locals_from_state, locals_from_sender = set(), set()
        for n in walk(f.get('body') or {}):
            if n['nodeType'] == 'VariableDeclarationStatement' and n.get('initialValue') and len(n.get('declarations') or []) == 1 and n['declarations'][0]:
                v = n['initialValue']
                if base_state(world, v)[0] is not None: locals_from_state.add(n['declarations'][0]['id'])
                if any(is_sender(x) for x in walk(v)) and v['nodeType'] != 'IndexAccess': locals_from_sender.add(n['declarations'][0]['id'])
        for c in conditions(f):
            nodes = list(walk(c))
            ref = lambda x: x.get('referencedDeclaration') if x['nodeType'] == 'Identifier' else None
            sender = lambda e: any(is_sender(x) or ref(x) in locals_from_sender for x in walk(e))
            stored = lambda e: any(world.is_state(ref(x)) or ref(x) in locals_from_state or (x['nodeType'] == 'FunctionCall' and
                                   x['expression'].get('referencedDeclaration') in returns_state) for x in walk(e))
            param = lambda e: any(ref(x) in param_ids for x in walk(e))
            add(True, 'cond')
            add(param(c), 'cond_param'); add(stored(c), 'cond_state')
            for x in nodes:
                t = x['nodeType']
                if t == 'BinaryOperation' and x['operator'] in ('==', '!='):
                    for a, b in ((x['leftExpression'], x['rightExpression']), (x['rightExpression'], x['leftExpression'])):
                        if sender(a) and a['nodeType'] != 'IndexAccess':
                            add(stored(b), 'cond_sender_eq_state'); add(param(b), 'cond_sender_eq_param')
                            add(b['nodeType'] == 'FunctionCall' and b.get('kind') == 'functionCall' and ' external' in type_of(b['expression']), 'cond_sender_eq_extcall')
                        zero = b['nodeType'] == 'Literal' and b.get('value') in ('0', '0x0', '0x0000000000000000000000000000000000000000') or b['nodeType'] == 'FunctionCall' and b.get(
                            'kind') == 'typeConversion' and (b['arguments'] or [{}])[0].get('value') in ('0', '0x0', '0x0000000000000000000000000000000000000000')
                        if zero:
                            add(param(a), 'cond_param_zero')
                            s, k = base_state(world, a)
                            add(s is not None, 'cond_state_zero' + ('_map' if k else '')); add(s in written, 'cond_written_state_zero')
                if t == 'IndexAccess' and x.get('indexExpression') and sender(x['indexExpression']):
                    add(base_state(world, x)[0] is not None, 'cond_state_by_sender'); add(base_state(world, x)[0] is not None and type_of(x) == 'bool', 'cond_state_bool_by_sender')
                if t in ('Identifier', 'IndexAccess'):
                    s, k = base_state(world, x)
                    if s is not None:
                        add(type_of(x) == 'bool', 'cond_state_bool'); add(k == 2, 'cond_state_map_map'); add(s in written, 'cond_on_written_state')
                        add(s in written and type_of(x) == 'bool', 'cond_on_written_bool')
                if t == 'FunctionCall' and x.get('kind') == 'functionCall' and not is_sender(x):
                    add(x['expression'].get('referencedDeclaration') in sender_fns, 'cond_via_sender_fn')
                if t == 'FunctionCall' and x.get('kind') == 'functionCall' and any(sender(a) for a in x.get('arguments') or []):
                    add(' external' in type_of(x['expression']), 'cond_extcall_with_sender')
                    add(x['expression'].get('referencedDeclaration') in {f['id'] for f in fs}, 'cond_internal_with_sender')
    for f in fs:
        for n in walk(f.get('body') or {}):
            t = n['nodeType']
            if t == 'FunctionCall' and n.get('kind') == 'functionCall':
                ty = type_of(n['expression'])
                add(' external' in ty and ' view' not in ty and ' pure' not in ty, 'extcall'); add(' external' in ty and ' view' in ty, 'extcall_view')
                ident = (n['expression'].get('typeDescriptions') or {}).get('typeIdentifier') or ''
                add(bool(re.match(r't_function_(barecall|bare|send|transfer)[_$]', ident)), 'lowlevel'); add('delegatecall' in ident, 'delegatecall')
                add('ecrecover' in ident, 'ecrecover')
                for a in n.get('arguments') or []:
                    add(is_sender(a) and n['expression'].get('referencedDeclaration') in {g['id'] for g in fs}, 'internal_with_sender')
            add(t in ('ForStatement', 'WhileStatement', 'DoWhileStatement'), 'loop')
            add(t == 'InlineAssembly', 'assembly'); add(t == 'UncheckedBlock', 'unchecked'); add(t == 'EmitStatement', 'emit')
            add(t == 'MemberAccess' and n.get('memberName') == 'origin' and n['expression'].get('name') == 'tx', 'tx_origin')
            add(is_sender(n), 'sender')
    return A


def site_atoms(world, fn, call):
    """Atoms (prefix C:site_) for one external call `call` inside function fn."""
    A = set(); add = lambda c, name: A.add('C:site_' + name) if c else None
    parents = {}
    for n in walk(fn['body']):
        for k, v in n.items():
            for x in v if isinstance(v, list) else [v]:
                if isinstance(x, dict) and 'nodeType' in x: parents[id(x)] = (n, k)
    start, end = pos(call); cur, stored_in, up = call, [], []
    while id(cur) in parents:
        up.append(parents[id(cur)]); cur = up[-1][0]
    stmt = None
    for p, key in up:
        t = p['nodeType']
        if stmt is None:
            add(t == 'BinaryOperation' and p['operator'] in ('&&', '||'), 'in_and_or')
            add(t == 'UnaryOperation' and p.get('operator') == '!', 'negated')
            add(t == 'Conditional' and key == 'condition', 'as_condition'); add(t == 'Conditional' and key != 'condition', 'in_ternary')
            add(t == 'FunctionCall' and (p.get('expression') or {}).get('name') in ('require', 'assert'), 'in_require')
            add(t == 'FunctionCall' and (p.get('expression') or {}).get('name') not in ('require', 'assert') and key == 'arguments', 'as_argument')
            add(t == 'IfStatement' and key == 'condition', 'as_condition'); add(t == 'Return', 'returned'); add(t == 'TryStatement' and key == 'externalCall', 'in_try')
            if t == 'VariableDeclarationStatement': stored_in = [d['id'] if d else None for d in p.get('declarations') or []]; add(True, 'to_local')
            if t == 'Assignment' and key == 'rightHandSide':
                left = p['leftHandSide']; parts = left.get('components') or [] if left['nodeType'] == 'TupleExpression' else [left]
                stored_in = [(x or {}).get('referencedDeclaration') for x in parts]; add(True, 'to_variable'); add(any(world.is_state(v) for v in stored_in), 'to_state')
            add(t == 'ExpressionStatement', 'statement')
        if t.endswith('Statement') or t == 'Return':
            stmt = stmt or p
        add(t in ('ForStatement', 'WhileStatement', 'DoWhileStatement'), 'in_loop')
        add(t == 'IfStatement' and key != 'condition', 'in_branch')
    if stmt is not None and stmt['nodeType'] == 'ExpressionStatement' and stmt['expression'] is call:
        add(True, 'bare')
    first = stored_in[0] if stored_in else None
    if stored_in:
        add(first is None, 'flag_skipped')
        named = {p['id'] for p in fn['returnParameters']['parameters']}
        add(first in named, 'to_return_variable')
        reads = [n for n in walk(fn['body']) if n['nodeType'] == 'Identifier' and n.get('referencedDeclaration') == first and pos(n)[0] >= end] if first else []
        cond = [x for c in conditions(fn) for x in walk(c) if x['nodeType'] == 'Identifier' and x.get('referencedDeclaration') == first and pos(x)[0] >= end] if first else []
        add(bool(reads), 'flag_used_later'); add(bool(cond), 'flag_in_condition')
        add(any(parents.get(id(r), ({}, ''))[0].get('nodeType') == 'Assignment' and parents[id(r)][1] == 'leftHandSide' for r in reads), 'flag_overwritten')
    ident = (call['expression'].get('typeDescriptions') or {}).get('typeIdentifier') or ''
    add(bool(re.match(r't_function_(barecall|bare)[_$]', ident)), 'is_call'); add('_send_' in ident, 'is_send'); add('external' in ident, 'is_interface_call')
    e = call['expression']
    while e.get('nodeType') in ('FunctionCallOptions', 'FunctionCall') and e.get('expression'): e = e['expression']
    target = e.get('expression') or {}
    add(any(is_sender(x) for x in walk(target)), 'to_sender')
    refs = [x.get('referencedDeclaration') for x in walk(target) if x['nodeType'] == 'Identifier']
    add(any(world.is_state(r) for r in refs), 'target_state'); add(any(r in {p['id'] for p in fn['parameters']['parameters']} for r in refs), 'target_param')
    after = [n for n in walk(fn['body']) if n is not call and pos(n)[0] >= end]
    add(any(n['nodeType'] == 'InlineAssembly' for n in after), 'assembly_after')
    ext = [n for n in after if n['nodeType'] == 'FunctionCall' and n.get('kind') == 'functionCall' and ' external' in type_of(n['expression'])]
    add(any(' view' not in type_of(n['expression']) for n in ext), 'extcall_after'); add(any(' view' in type_of(n['expression']) for n in ext), 'view_call_after')
    is_bal = lambda n: n['nodeType'] == 'MemberAccess' and n.get('memberName') in ('balanceOf', 'balance')
    add(any(is_bal(n) for n in after), 'balance_read_after'); add(any(is_bal(n) for n in walk(fn['body']) if pos(n)[1] <= start), 'balance_read_before')
    add(any(is_bal(x) for c in conditions(fn) if pos(c)[0] >= end for x in walk(c)), 'balance_in_condition_after')
    add(any(pos(c)[0] >= end for c in conditions(fn)), 'condition_after')
    add(any(pos(l)[0] >= end for *_, l in writes(world, fn)), 'state_write_after'); add(any(pos(l)[0] < start for *_, l in writes(world, fn)), 'state_write_before')
    return A
