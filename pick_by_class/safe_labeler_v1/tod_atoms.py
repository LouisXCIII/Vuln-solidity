"""Atoms of a function for the TOD student, from the typed AST.
approve:  C:ap:<where>:<leaves>  a condition that compares the allowance and / or the new amount with 0
             where = require | if_revert | if_return | if_other;  leaves = allow0, amt0, joined by the operator (or / and)
          C:ap_blocks            one of them lets the call go on only if the allowance or the new amount is 0
swap:     C:min:<source>  one per source of each minimum;  C:min_direct  the minimum is a parameter, never written before;  C:min_lit0
          C:op:<name>  C:after_cond:<source>
"""
import feats as F
from flag_atoms import reverts, pos

MIN_ARG = {'swapExactTokensForTokens': (1,), 'swapExactTokensForETH': (1,), 'swapExactTokensForTokensSupportingFeeOnTransferTokens': (1,),
           'swapExactTokensForETHSupportingFeeOnTransferTokens': (1,), 'swapExactETHForTokens': (0,), 'swapExactETHForTokensSupportingFeeOnTransferTokens': (0,),
           'exactInputSingle': ('amountOutMinimum',), 'addLiquidity': (4, 5), 'addLiquidityETH': (2, 3), 'removeLiquidity': (3, 4), 'removeLiquidityETH': (2, 3),
           'removeLiquidityETHSupportingFeeOnTransferTokens': (2, 3)}
OTHER = ('swap', 'exactInput', 'exactOutput', 'addLiquidity', 'removeLiquidity', 'swapTokensForExactTokens', 'swapETHForExactTokens', 'swapTokensForExactETH', 'mint', 'increaseLiquidity', 'decreaseLiquidity', 'exchange', 'add_liquidity', 'remove_liquidity')


def callee(c):
    e = c.get('expression') or {}
    while e.get('nodeType') in ('FunctionCallOptions',) or e.get('nodeType') == 'FunctionCall': e = e.get('expression') or {}
    if e.get('memberName') in ('value', 'gas') and (e.get('expression') or {}).get('nodeType') == 'MemberAccess': e = e['expression']
    return e


def external(c): return c['nodeType'] == 'FunctionCall' and ' external' in F.ts(callee(c)) and callee(c).get('nodeType') == 'MemberAccess'


def min_calls(f): return [c for c in F.walk(f['body']) if external(c) and callee(c).get('memberName') in MIN_ARG and 'function' in F.ts(callee(c)) and 'type' not in F.ts(c)[:4] and (c.get('expression') or {}).get('memberName') not in ('value', 'gas')]


def other_calls(f): return sorted({callee(c)['memberName'] for c in F.walk(f['body']) if external(c) and callee(c).get('memberName') in OTHER and c not in min_calls(f)})


def mins(c):
    want = MIN_ARG[callee(c)['memberName']]; args = c.get('arguments') or []
    if want == ('amountOutMinimum',):
        s = args[0] if args else {}
        names = s.get('names') or []
        if s.get('nodeType') == 'FunctionCall' and s.get('kind') == 'structConstructorCall':
            i = names.index('amountOutMinimum') if 'amountOutMinimum' in names else len(s['arguments']) - 2
            return [s['arguments'][i]]
        return [s]
    return [args[i] for i in want if i < len(args)]


def swap_atoms(leaf, f, call):
    r = F.Reader(leaf); params = {p['id'] for p in f['parameters']['parameters']}; env = {i: frozenset(['param']) for i in params}; a = {'op:' + callee(call)['memberName']}
    for n in F.walk(f['body']):
        if n['nodeType'] == 'VariableDeclarationStatement' and pos(n) < pos(call):
            s = r.src(n.get('initialValue'), env)
            for d in n.get('declarations') or []:
                if d: env[d['id']] = s
    written = {(n.get('leftHandSide') or n.get('subExpression') or {}).get('referencedDeclaration') for n in F.walk(f['body']) if n['nodeType'] in ('Assignment', 'UnaryOperation') and pos(n) < pos(call)}
    direct, first = [], (call.get('arguments') or [{}])[0]; sold = None if any(m is first for m in mins(call)) else first.get('referencedDeclaration')
    for m in mins(call):
        a.update('min:' + x for x in r.src(m, env))
        direct.append(m.get('nodeType') == 'Identifier' and m.get('referencedDeclaration') in params - written and m.get('referencedDeclaration') != sold)
        if m.get('nodeType') == 'Literal' and m.get('value') in ('0', '1'): a.add('min_lit0')
        if m.get('nodeType') == 'Identifier' and m.get('referencedDeclaration') in params & written: a.add('min_param_rewritten')
    a.add('min_direct' if direct and all(direct) else 'min_partly' if any(direct) else 'min_not_direct')
    return sorted('C:' + x for x in a)


def approve_atoms(leaf, f):
    params = {p['id'] for p in f['parameters']['parameters']}; a = set(F.atoms(leaf, f))
    body = [f] + [d for d in (leaf.defs.get(callee_id(c)) if ((c.get('expression') or {}).get('expression') or {}).get('name') == 'super' else leaf.resolve(callee_id(c)) for c in F.walk(f['body']) if c['nodeType'] == 'FunctionCall') if d is not None and d.get('nodeType') == 'FunctionDefinition']
    body += [leaf.resolve((m.get('modifierName') or {}).get('referencedDeclaration')) for m in f.get('modifiers') or []]

    def leaves(e):
        """(set of leaf names, operators) of a condition"""
        t = e.get('nodeType')
        if t == 'TupleExpression': return leaves((e.get('components') or [{}])[0] or {})
        if t == 'UnaryOperation' and e.get('operator') == '!': s, o = leaves(e['subExpression']); return s, o | {'not'}
        if t == 'BinaryOperation' and e['operator'] in ('&&', '||'):
            (s1, o1), (s2, o2) = leaves(e['leftExpression']), leaves(e['rightExpression']); return s1 | s2, o1 | o2 | {'and' if e['operator'] == '&&' else 'or'}
        if t == 'BinaryOperation' and e['operator'] in ('==', '!=', '>', '<', '<=', '>='):
            l, r = e['leftExpression'], e['rightExpression']; zero = lambda x: x.get('nodeType') == 'Literal' and x.get('value') == '0'
            x = l if zero(r) else r if zero(l) else None
            if x is None: return {'other'}, set()
            sign = 'is0' if e['operator'] in ('==', '<=') else 'not0'
            if x.get('nodeType') == 'IndexAccess' and (x.get('baseExpression') or {}).get('nodeType') in ('IndexAccess', 'MemberAccess') or x.get('nodeType') == 'FunctionCall': return {'allow_' + sign}, set()
            if x.get('nodeType') == 'Identifier' and 'uint' in F.ts(x): return {'amt_' + sign}, set()
        return {'other'}, set()
    for g in body:
        if g is None or not g.get('body'): continue
        for n in F.walk(g['body']):
            e = where = None
            if n['nodeType'] == 'FunctionCall' and (n.get('expression') or {}).get('name') in ('require', 'assert'): e, where = n['arguments'][0], 'require'
            elif n['nodeType'] == 'IfStatement':
                e = n['condition']; t = n.get('trueBody') or {}
                ret = any(x['nodeType'] == 'Return' for x in F.walk(t)); w = any(x['nodeType'] == 'Assignment' for x in F.walk(t))
                where = 'if_revert' if reverts(t) else 'if_return' if ret and not w else 'if_write' if w else 'if_other'
            if e is None: continue
            s, o = leaves(e)
            if where == 'require' and ('allow_is0' in s and 'or' not in o or s == {'allow_is0', 'amt_is0'} and o == {'or'}): a.add('C:ap_blocks')
            if where in ('if_revert', 'if_return') and (s == {'allow_not0'} and not o or s == {'allow_not0', 'amt_not0'} and o == {'and'}): a.add('C:ap_blocks')
            if any(x.startswith(('allow_', 'amt_')) for x in s): a.add('C:ap:%s:%s:%s' % (where, '+'.join(sorted(s)), '+'.join(sorted(o))))
    return sorted(a)


def callee_id(c): return (c.get('expression') or {}).get('referencedDeclaration')
