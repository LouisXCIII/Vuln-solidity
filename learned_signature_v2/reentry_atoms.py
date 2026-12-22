"""Two Reentrancy shapes that the v14 rule (PR 21) does not look at, found in version pairs where the authors later added a lock. Prefix `R:`.

R:check_call_write   a stored flag is tested, control goes to an address the caller chose with data the caller chose, then the flag is set.
R:balance_gap        a balance is read, control goes out the same way, the balance is read again and the gain is tested. Two nested runs are
                     both satisfied by one payment.
R:lock               a modifier or helper with the name of a lock, or a slot that is tested and set before the call and set again after it.
R:role_only            one stored address, or the holders of a stored flag, may call. `sender owns this token` is not a role.
R:target_vetted      the called address is looked up in storage by a condition before the call (a whitelist).

Changed after the first 14 alerts on npm files were read: slots of one struct are told apart, the address that gets control in
check_call_write must itself come from the caller, locks are recognised by what they do, whitelists count.
"""
import re

from . import atoms as T
from . import guard_atoms as G

LOCK = re.compile(r'reentran|^lock(ed)?$|mutex|^protected$|^isNotLocked$', re.I)
SETTLED = ('==', '!=', '>', '<', '>=', '<=')


def _slot(world, e):
    """(state variable, member names on the way) so that state.sets[x] and state.factories[x] are two slots."""
    root, names = T.base_state(world, e)[0], []
    while e and root is not None:
        if e.get('nodeType') == 'MemberAccess': names.append(e.get('memberName')); e = e['expression']
        elif e.get('nodeType') == 'IndexAccess': e = e['baseExpression']
        else: break
    return None if root is None else (root, tuple(names))


def _read_slots(world, condition):
    """Slots a condition reads, each at its full length only (not also `state` for `state.sets[x]`)."""
    out, stack = set(), [condition]
    while stack:
        n = stack.pop()
        if isinstance(n, list): stack.extend(n); continue
        if not isinstance(n, dict): continue
        if n.get('nodeType') in ('Identifier', 'IndexAccess', 'MemberAccess') and _slot(world, n):
            out.add(_slot(world, n))
            while n.get('nodeType') in ('IndexAccess', 'MemberAccess'):
                stack.append(n.get('indexExpression')); n = n.get('baseExpression') or n.get('expression') or {}
            continue
        stack.extend(v for k, v in n.items() if k != 'typeDescriptions' and isinstance(v, (dict, list)))
    return out


def _free_calls(world, fn, copy):
    """External calls in fn's own body whose caller-chosen address and caller-chosen bytes both reach the callee."""
    for n in T.walk(fn['body']):
        if n['nodeType'] != 'FunctionCall' or n.get('kind') != 'functionCall': continue
        ident = (n['expression'].get('typeDescriptions') or {}).get('typeIdentifier') or ''
        args = n.get('arguments') or []
        if re.match(r't_function_barecall_', ident):
            if args and copy(G._called(n).get('expression')) and copy(args[0]): yield n
        elif ' external' in T.type_of(n['expression']) and ' view' not in T.type_of(n['expression']):
            if any(T.type_of(a).startswith('bytes ') and copy(a) for a in args) and any(T.type_of(a).startswith(('address', 'contract')) and copy(a) for a in args + [
                    G._called(n).get('expression')] if a): yield n


def reentry_atoms(world, fn, con):
    A, fs = set(), world.closure(con, fn)
    if any(LOCK.search((m.get('modifierName') or {}).get('name') or '') for m in fn.get('modifiers') or []) or any(LOCK.search(f.get('name') or '') for f in fs):
        A.add('R:lock')
    for c in [c for f in fs for c in T.conditions(f)]:
        nodes = list(T.walk(c))
        if any(x['nodeType'] == 'BinaryOperation' and x['operator'] == '||' for x in nodes): continue
        for x in nodes:
            if x['nodeType'] == 'BinaryOperation' and x['operator'] in ('==', '!='):
                for a, b in ((x['leftExpression'], x['rightExpression']), (x['rightExpression'], x['leftExpression'])):
                    if any(T.is_sender(y) for y in T.walk(a)) and a['nodeType'] != 'IndexAccess' and T.base_state(world, b)[0] is not None and T.base_state(world, b)[1] == 0: A.add('R:role_only')
            if x['nodeType'] == 'IndexAccess' and T.type_of(x) == 'bool' and T.base_state(world, x)[1] == 1 and any(T.is_sender(y) for y in T.walk(x.get('indexExpression') or {})): A.add('R:role_only')
    sent, copy = G.from_caller(world, con, fn, fs)
    balance = lambda e: any(x['nodeType'] in ('MemberAccess', 'Identifier') and re.match(r'balance(Of)?$', x.get('memberName') or x.get('name') or '') for x in T.walk(e or {}))
    for call in _free_calls(world, fn, copy):
        start, end = T.pos(call)
        conditions = [c for c in T.conditions(fn) if T.pos(c)[1] <= start]
        tested = {s for c in conditions for s in _read_slots(world, c)}
        guarded = tested | {s for f in fs if f['nodeType'] == 'ModifierDefinition' for c in T.conditions(f) for s in _read_slots(world, c)}
        before = {_slot(world, l) for *_, l in T.writes(world, fn) if T.pos(l)[1] <= start}
        after = {_slot(world, l) for *_, l in T.writes(world, fn) if T.pos(l)[0] >= end}
        if guarded & before & after: A.add('R:lock')
        e = G._called(call).get('expression')
        target = {x.get('referencedDeclaration') for x in T.walk(e or {}) if x['nodeType'] == 'Identifier'} & sent
        if any(x['nodeType'] == 'IndexAccess' and T.base_state(world, x)[0] is not None and any(
                y['nodeType'] == 'Identifier' and y.get('referencedDeclaration') in target for y in T.walk(x.get('indexExpression') or {}))
               for c in conditions for x in T.walk(c)): A.add('R:target_vetted')
        if copy(e) and (tested & after) - before: A.add('R:check_call_write')
        first = {n['declarations'][0]['id'] for n in T.walk(fn['body']) if n['nodeType'] == 'VariableDeclarationStatement' and T.pos(n)[1] <= start and len(n.get('declarations') or []) == 1
                 and n['declarations'][0] and balance(n.get('initialValue'))}
        gaps = [n for n in T.walk(fn['body']) if n['nodeType'] == 'BinaryOperation' and n['operator'] in ('-',) + SETTLED and T.pos(n)[0] >= end and any(
            x['nodeType'] == 'Identifier' and x.get('referencedDeclaration') in first for x in T.walk(n))]
        if first and gaps and any(T.pos(c)[0] >= end for c in T.conditions(fn)): A.add('R:balance_gap')
    return A
