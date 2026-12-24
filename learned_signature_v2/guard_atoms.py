"""More function atoms, written after reading why the first two hand-written signatures failed (RESULT_hand_signatures.json).

Each one is a protection the first atoms did not see. Prefix `G:`. Unlike atoms.py this file looks at the names of modifiers: a guard whose
body lies in another contract cannot be recognised in any other way.
"""
import re

from . import atoms as T

INITIALIZER = re.compile(r'initiali[sz]|^init(er)?$|^once$', re.I)
GUARD = re.compile(r'^_*(only|when|if|require|check)?_?(caller_?is_?)?(contract_?)?(auth|admin|owner|govern|role|restrict|permission|requires?auth|requirerole|guardian|keeper|operator|minter|delegat)|^_*only|^_*is(Owner|Admin|Auth)', re.I)


def _called(call):
    e = call['expression']
    return e['expression'] if e.get('nodeType') == 'FunctionCallOptions' else e


def from_caller(world, con, fn, fs):
    """Ids of the variables that hold what the caller sent: parameters of fn, locals copied from them, and the parameters of internal functions
    they are passed to. A value built from them (abi.encode, a hash, a sum) does not count."""
    ids, by_id, grown = {p['id'] for p in fn['parameters']['parameters']}, {f['id']: f for f in fs}, True
    def copy(e):
        while e and e.get('nodeType') in ('IndexAccess', 'MemberAccess', 'IndexRangeAccess') or e and e.get('nodeType') == 'FunctionCall' and e.get('kind') == 'typeConversion':
            e = (e.get('arguments') or [None])[0] if e['nodeType'] == 'FunctionCall' else e.get('baseExpression') or e.get('expression')
        return bool(e) and e.get('nodeType') == 'Identifier' and e.get('referencedDeclaration') in ids
    while grown:
        before = len(ids)
        for f in fs:
            for n in T.walk(f.get('body') or {}):
                if n['nodeType'] == 'VariableDeclarationStatement' and len(n.get('declarations') or []) == 1 and n['declarations'][0] and copy(n.get('initialValue')):
                    ids.add(n['declarations'][0]['id'])
                if n['nodeType'] == 'FunctionCall' and n.get('kind') == 'functionCall':
                    g, e = by_id.get(n['expression'].get('referencedDeclaration')), n['expression']
                    if g is None and e.get('nodeType') == 'Identifier':                     # an override: same name and count
                        g = next((x for x in fs if x.get('name') == e.get('name') and len(x['parameters']['parameters']) == len(n.get('arguments') or [])), None)
                    if g is None: continue
                    args = list(n.get('arguments') or [])
                    if e.get('nodeType') == 'MemberAccess' and len(args) == len(g['parameters']['parameters']) - 1: args = [e['expression']] + args     # using L for T
                    ids.update(p['id'] for p, a in zip(g['parameters']['parameters'], args) if copy(a))
        grown = len(ids) > before
    return ids, copy


def contract_guards_callers(world, con):
    """Does another entry function of this contract let only some callers in? An open setter next to guarded ones is an oversight; in a contract
    without any guard (a counter, a mock, a tutorial) it is the design. Upgrade and initializer functions do not count."""
    if 'guards callers' not in con:
        con['guards callers'] = False
        for c in world.mro(con):
            for f in c['nodes']:
                if con['guards callers'] or f.get('nodeType') != 'FunctionDefinition' or not f.get('body') or f.get('visibility') not in ('public', 'external') or f.get(
                        'stateMutability') in ('view', 'pure') or f.get('isConstructor') or f.get('kind') == 'constructor' or re.match(r'upgradeTo|initiali', f.get('name') or ''):
                    continue
                con['guards callers'] = bool({'G:guard_name', 'G:guard_gets_sender', 'C:cond_sender_eq_state', 'C:cond_state_bool_by_sender'} &
                                             (T.function_atoms(world, f, con) | guard_atoms(world, f, con, look_around=False)))
    return con['guards callers']


def guard_atoms(world, fn, con, look_around=True):
    A, fs = set(), world.closure(con, fn)
    add = lambda c, name: A.add('G:' + name) if c else None
    own = {p['id'] for p in fn['parameters']['parameters']}
    sent, copy = from_caller(world, con, fn, fs)
    uses = lambda e, ids: any(x['nodeType'] == 'Identifier' and x.get('referencedDeclaration') in ids for x in T.walk(e or {}))
    add(con.get('contractKind') == 'library', 'library'); add(con.get('abstract') or con.get('fullyImplemented') is False, 'abstract')
    for m in fn.get('modifiers') or []:
        name = (m.get('modifierName') or {}).get('name') or ''
        add(INITIALIZER.search(name), 'initializer'); add(GUARD.search(name), 'guard_name')
        add(any(T.is_sender(x) for a in m.get('arguments') or [] for x in T.walk(a)), 'guard_gets_sender')
    for f in fs:
        for n in T.walk(f.get('body') or {}):                                            # a check left to a derived contract
            if n['nodeType'] == 'FunctionCall' and n.get('kind') == 'functionCall' and n['expression'].get('nodeType') == 'Identifier':
                g = world.decl.get(n['expression'].get('referencedDeclaration')) or {}
                add(g.get('nodeType') == 'FunctionDefinition' and not world.dispatch(con, g).get('body'), 'calls_unwritten_function')
        modifier = f['nodeType'] == 'ModifierDefinition'
        for n in T.walk(f.get('body') or {}):
            if n['nodeType'] == 'BinaryOperation' and n['operator'] in ('==', '!='):
                add(any(s.get('nodeType') == 'FunctionCall' and s.get('kind') == 'typeConversion' and any(x.get('name') == 'this' for x in s.get('arguments') or [])
                        for s in (n['leftExpression'], n['rightExpression'])), 'this_compared')
            if n['nodeType'] != 'FunctionCall' or n.get('kind') != 'functionCall':
                continue
            e, ident = _called(n), (n['expression'].get('typeDescriptions') or {}).get('typeIdentifier') or ''
            outside = ' external' in T.type_of(n['expression'])
            add(ident.startswith('t_function_keccak256') and any(uses(a, sent) for a in n.get('arguments') or []), 'param_hashed')
            add(modifier and outside, 'modifier_asks_outside')
            add(outside and any(T.is_sender(a) for a in n.get('arguments') or []), 'outside_gets_sender')
            add(GUARD.search(e.get('name') or '') and e.get('nodeType') == 'Identifier', 'guard_name')
            if re.match(r't_function_barecall_', ident) and n.get('arguments'):
                add(copy(e.get('expression')) and copy(n['arguments'][0]), 'raw_call_from_params')
        for c in T.conditions(f):
            for x in T.walk(c):
                if x['nodeType'] == 'IndexAccess' and uses(x.get('indexExpression'), sent):
                    add(T.base_state(world, x)[0] is not None, 'param_looked_up')
        for s, steps, op, right, left in T.writes(world, f):
            direct = right is not None and op == '=' and uses(right, own if f is fn else sent)
            var = world.decl.get(s) or {}
            add(direct and steps == 0 and var.get('stateVariable', True), 'setting_from_param')
            key = left.get('indexExpression') if left.get('nodeType') == 'IndexAccess' else None
            add(direct and steps >= 1 and key is not None and uses(key, own if f is fn else sent), 'map_setting_from_param')
            add(direct and steps == 0 and T.type_of(left).startswith(('address', 'contract')), 'address_setting_from_param')
    add(look_around and contract_guards_callers(world, con), 'others_guarded')
    last = ((fn.get('body') or {}).get('statements') or [{}])[-1]
    add(last.get('nodeType') == 'RevertStatement', 'always_reverts')
    return A
