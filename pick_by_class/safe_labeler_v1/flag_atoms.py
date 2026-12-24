"""Atoms of one call site for the SAFE student: what happens to the success value, read from the typed AST.

  C:flag:<fate>   the first thing that happens to it, in source order
     require | require_or    condition of require / assert (require_or: only one side of an ||)
     branch_revert           an if whose failing side always reverts
     branch_both | branch_empty   an if that does something on one side, or on neither
     returned                part of a return value, or stored in a named return value that is not written again
     late | sometimes        used only after the loop that holds the call, or only under another condition
     overwritten | event | arg | stored | cleared | unread | dropped
  C:flag_loop     the call is in a loop          C:flag_second:<fate>   the next use after an event or a storage write
and everything of feats_call.atoms. It says nothing about who may call or how much is moved.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'signature_v2_exec'))
import feats as F
import feats_call as FC

LOOPS = ('ForStatement', 'WhileStatement', 'DoWhileStatement')
pos = lambda n: int(n['src'].split(':')[0])
end = lambda n: sum(map(int, n['src'].split(':')[:2]))


def reverts(s):
    """The statement (or block) always ends in a revert."""
    if not isinstance(s, dict): return False
    t = s.get('nodeType')
    if t in ('Block', 'UncheckedBlock'): return any(reverts(x) for x in s.get('statements') or [])
    if t in ('RevertStatement', 'Throw'): return True
    if t == 'IfStatement': return reverts(s.get('trueBody')) and reverts(s.get('falseBody'))
    if t == 'ExpressionStatement':
        c = s['expression']; e = c.get('expression') or {}
        if c.get('nodeType') != 'FunctionCall' or e.get('nodeType') != 'Identifier': return False
        if e.get('name') == 'revert': return True
        a = (c.get('arguments') or [{}])[0]
        return e.get('name') in ('require', 'assert') and a.get('nodeType') == 'Literal' and a.get('value') == 'false'
    return t == 'InlineAssembly' and 'revert(' in str(s.get('operations', ''))


def empty(s): return not isinstance(s, dict) or s.get('nodeType') in ('Block', 'UncheckedBlock') and not s.get('statements')


def chain_to(root, test):
    """Path of nodes from root to the first node that passes `test`."""
    path = []

    def go(n):
        if isinstance(n, dict):
            if 'nodeType' in n:
                path.append(n)
                if test(n): return True
            for k, v in n.items():
                if k not in ('typeDescriptions', 'src') and isinstance(v, (dict, list)) and go(v): return True
            if 'nodeType' in n: path.pop()
        elif isinstance(n, list): return any(go(x) for x in n)
        return False
    return path if go(root) else None


def fate(path, f):
    """What the expression path[-1] is used for, given the nodes around it. -> (fate, id of the variable that takes it)"""
    neg, disj, child = False, False, path[-1]
    for p in reversed(path[:-1]):
        t = p['nodeType']
        if t == 'TupleExpression':
            parts = p.get('components') or []
            if len(parts) > 1 and any(x is child for x in parts[1:]): return 'arg', None
        elif t == 'UnaryOperation' and p.get('operator') == '!': neg = not neg
        elif t == 'BinaryOperation' and p.get('operator') in ('&&', '||', '==', '!='):
            if p['operator'] in ('&&', '||'): disj |= (p['operator'] == '||') != neg
            else:
                o = p['rightExpression'] if p['leftExpression'] is child else p['leftExpression']
                if o.get('nodeType') != 'Literal' or o.get('value') not in ('true', 'false'): return 'arg', None
                neg ^= (p['operator'] == '==') != (o['value'] == 'true')
        elif t == 'FunctionCall':
            n = (p.get('expression') or {}).get('name')
            if n in ('require', 'assert') and p['arguments'][0] is child: return ('arg' if neg else 'require_or' if disj else 'require'), None
            if p.get('kind') == 'typeConversion': child = p; continue
            return ('event' if any(q['nodeType'] == 'EmitStatement' and q.get('eventCall') is p for q in path) or 'event ' in F.ts(p.get('expression')) else 'arg'), None
        elif t == 'EmitStatement': return 'event', None
        elif t == 'IfStatement':
            if p.get('condition') is not child: return 'dropped', None
            bad, good = (p.get('trueBody'), p.get('falseBody')) if neg else (p.get('falseBody'), p.get('trueBody'))
            if not disj and reverts(bad): return 'branch_revert', None
            return ('branch_empty' if empty(bad) and empty(good) else 'branch_both'), None
        elif t in ('Conditional', 'WhileStatement', 'ForStatement'): return ('branch_both' if p.get('condition') is child else 'arg'), None
        elif t == 'Return': return 'returned', None
        elif t == 'TryStatement': return 'branch_both', None
        elif t == 'VariableDeclarationStatement':
            d = (p.get('declarations') or [None])[0]; return ('var', d['id']) if d else ('dropped', None)
        elif t == 'Assignment':
            side = p['leftHandSide']; l = (side.get('components') or [None])[0] if side.get('nodeType') == 'TupleExpression' else side
            if not l: return 'dropped', None
            if side is child or l is child: return ('cleared' if (p.get('rightHandSide') or {}).get('nodeType') == 'Literal' else 'overwritten'), None
            if p.get('operator') != '=': return 'arg', None
            return ('var', l['referencedDeclaration']) if l.get('nodeType') == 'Identifier' else ('stored', None)
        elif t in ('ExpressionStatement', 'Block', 'UncheckedBlock'): return 'dropped', None
        else: return 'arg', None
        child = p
    return 'arg', None


def atoms(leaf, f, src):
    path = chain_to(f['body'], lambda n: n.get('src') == src and n['nodeType'] == 'FunctionCall')
    base = FC.atoms(leaf, f, src)
    if not path or base is None: return None
    got, var = fate(path, f); mine = {id(p) for p in path}; a = set(base); rounds = 0; at = end(path[-1]); names = {p['id'] for p in (f.get('returnParameters') or {}).get('parameters') or []}
    seen = []
    while got == 'var' and rounds < 4:
        rounds += 1
        stmt = max((end(p) for p in path if p['nodeType'] in ('Assignment', 'VariableDeclarationStatement')), default=at) if rounds == 1 else at
        uses = sorted((n for n in F.walk(f['body']) if n['nodeType'] == 'Identifier' and n.get('referencedDeclaration') == var and pos(n) >= stmt), key=pos)
        if not uses: got = 'returned' if var in names else 'stored' if var in leaf.state else 'unread'; break
        up = chain_to(f['body'], lambda n, u=uses[0]: n is u)
        now, v2 = fate(up, f); at = end(uses[0]); there = {id(p) for p in up}
        if any(p['nodeType'] in LOOPS and id(p) not in there for p in path): now = 'late'          # used after the loop: only the last call counts
        elif any(p['nodeType'] in ('IfStatement', 'Conditional') + LOOPS and id(p) not in mine and not any(x is uses[0] for x in F.walk(p.get('condition') or {})) for p in up):
            now = 'sometimes'                                                                      # used only under another condition
        if now == 'dropped': now = 'arg'
        if now in ('event', 'arg', 'stored'): seen.append(now); continue
        got, var = (now, v2) if now != 'var' else ('var', v2)
    if got == 'var': got = seen[0] if seen else 'arg'
    elif got == 'unread' and seen: got = seen[0]
    elif seen: a.add('C:flag_second:' + got)
    a.add('C:flag:' + got)
    if any(p['nodeType'] in LOOPS for p in path): a.add('C:flag_loop')
    inner = [p for p in path if p['nodeType'] == 'IfStatement']
    if inner: a.add('C:in_if')
    return sorted(a)


# ---- calls that make the whole function unfit for a SAFE label ---------------------------------------------------------------------

def other_drops(f, known):
    """Kinds of success values dropped by calls that the experiment does not look at (approve, delegatecall, ...). Any hit = silence."""
    out = set()
    for s in F.walk(f['body']):
        if s['nodeType'] != 'ExpressionStatement': continue
        c = s['expression']
        if c.get('nodeType') != 'FunctionCall' or c['src'] in known: continue
        e = c.get('expression') or {}
        while e.get('nodeType') == 'FunctionCallOptions': e = e.get('expression') or {}
        t = F.ts(e); m = e.get('memberName')
        if m in ('call', 'send', 'delegatecall', 'staticcall', 'callcode'): out.add(m)
        elif ' external' in t and 'returns (bool' in t: out.add('external bool')
        elif m in ('transfer', 'transferFrom') and ' external' in t: out.add('no return value')
    for s in F.walk(f['body']):
        if s['nodeType'] == 'InlineAssembly' and 'call(' in str(s.get('operations', '')) + str(s.get('AST', '')).replace("'name': 'call'", 'call('): out.add('assembly call')
        if s['nodeType'] == 'VariableDeclarationStatement' or s['nodeType'] == 'Assignment':
            v = s.get('initialValue') or s.get('rightHandSide') or {}
            m = (v.get('expression') or {})
            while m.get('nodeType') == 'FunctionCallOptions': m = m.get('expression') or {}
            if v.get('nodeType') == 'FunctionCall' and m.get('memberName') in ('delegatecall', 'staticcall', 'callcode') and v['src'] not in known: out.add('other low-level')
    return sorted(out)
