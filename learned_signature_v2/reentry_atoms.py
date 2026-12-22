"""Two Reentrancy shapes that the v14 rule (PR 21) does not look at, found in version pairs where the authors later added a lock. Prefix `R:`.

R:check_call_write   a stored flag is tested, control goes to an address the caller chose with data the caller chose, then the flag is set.
R:balance_gap        a balance is read, control goes out the same way, the balance is read again and the gain is tested. Two nested runs are
                     both satisfied by one payment.
R:lock               the function, its modifiers or helpers test a flag and set it before the call (any lock).
"""
import re

from . import atoms as T
from . import guard_atoms as G

LOCK = re.compile(r'reentran|^lock(ed)?$|mutex|^protected$|^isNotLocked$', re.I)
SETTLED = ('==', '!=', '>', '<', '>=', '<=')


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
    sent, copy = G.from_caller(world, con, fn, fs)
    balance = lambda e: any(x['nodeType'] in ('MemberAccess', 'Identifier') and re.match(r'balance(Of)?$', x.get('memberName') or x.get('name') or '') for x in T.walk(e or {}))
    for call in _free_calls(world, fn, copy):
        start, end = T.pos(call)
        tested = {T.base_state(world, x)[0] for c in T.conditions(fn) if T.pos(c)[1] <= start for x in T.walk(c) if x['nodeType'] in ('Identifier', 'IndexAccess')} - {None}
        before = {s for s, *_, l in T.writes(world, fn) if T.pos(l)[1] <= start}
        after = {s for s, k, op, right, l in T.writes(world, fn) if T.pos(l)[0] >= end}
        if (tested & after) - before: A.add('R:check_call_write')
        first = {n['declarations'][0]['id'] for n in T.walk(fn['body']) if n['nodeType'] == 'VariableDeclarationStatement' and T.pos(n)[1] <= start and len(n.get('declarations') or []) == 1
                 and n['declarations'][0] and balance(n.get('initialValue'))}
        gaps = [n for n in T.walk(fn['body']) if n['nodeType'] == 'BinaryOperation' and n['operator'] in ('-',) + SETTLED and T.pos(n)[0] >= end and any(
            x['nodeType'] == 'Identifier' and x.get('referencedDeclaration') in first for x in T.walk(n))]
        if first and gaps and any(T.pos(c)[0] >= end for c in T.conditions(fn)): A.add('R:balance_gap')
    return A
