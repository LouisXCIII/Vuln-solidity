"""Atoms of one external call for the UnusedReturn / UncheckedCall test. Same reader as feats.py; adds what happens to the returned bool.
  C:kind:<ERC20|CALL>  C:name:<transfer|transferFrom|call|send|...>  C:to:<src>  C:arg:<src>
  C:use:<statement|cond|return|arg|assign_read|assign_unread|other>
  C:after_cond:<src>  C:after_ext  C:after_send  C:after_write:<type>     what the rest of the function does
"""
import feats as F


def atoms(leaf, f, src):
    r = F.Reader(leaf); env = {p['id']: frozenset(['param']) for p in f['parameters']['parameters']}
    path = []
    def find(n):
        if isinstance(n, dict):
            if 'nodeType' in n:
                path.append(n)
                if n.get('src') == src and n['nodeType'] == 'FunctionCall': return True
            for k, v in n.items():
                if isinstance(v, (dict, list)) and k != 'typeDescriptions' and find(v): return True
            if 'nodeType' in n: path.pop()
        elif isinstance(n, list): return any(find(x) for x in n)
        return False
    if not find(f['body']): return None
    call = path[-1]; a = set(); start = int(src.split(':')[0]) + int(src.split(':')[1])
    for n in F.walk(f['body']):                                              # locals, in order
        if n['nodeType'] == 'VariableDeclarationStatement':
            s = r.src(n.get('initialValue'), env)
            for d in n.get('declarations') or []:
                if d: env[d['id']] = s
    c = call.get('expression') or {}
    while c.get('nodeType') in ('FunctionCallOptions',) or c.get('nodeType') == 'FunctionCall': c = c.get('expression') or {}
    if c.get('memberName') in ('value', 'gas'): c = c.get('expression') or {}
    a.add('name:%s' % c.get('memberName')); a.update('to:' + x for x in r.src(c.get('expression'), env))
    for x in call.get('arguments') or []: a.update('arg:' + y for y in r.src(x, env))
    use = 'other'
    for p in reversed(path[:-1]):
        t = p['nodeType']
        if t == 'TupleExpression': continue
        if t == 'ExpressionStatement': use = 'statement'
        elif t == 'Return': use = 'return'
        elif t in ('IfStatement', 'WhileStatement', 'Conditional', 'BinaryOperation', 'UnaryOperation'): use = 'cond'
        elif t == 'FunctionCall': use = 'cond' if (p.get('expression') or {}).get('name') in ('require', 'assert') else 'arg'
        elif t in ('VariableDeclarationStatement', 'Assignment'):
            d = [x['id'] for x in (p.get('declarations') or [])[:1] if x]
            if t == 'Assignment':
                l = p['leftHandSide']; l = (l.get('components') or [None])[0] if l.get('nodeType') == 'TupleExpression' else l
                d = [l['referencedDeclaration']] if l and l.get('referencedDeclaration') else []
            later = any(n['nodeType'] == 'Identifier' and n.get('referencedDeclaration') in d and int(n['src'].split(':')[0]) > start for n in F.walk(f['body']))
            use = 'assign_read' if later else 'assign_unread'
        elif t == 'TryStatement': use = 'cond'
        break
    a.add('use:' + use)
    tail = F.Reader(leaf); tail.block([s for s in _after(f['body'], start)], dict(env))
    for x in tail.a:
        for p in ('cond_has:', 'write:'):
            if x.startswith(p): a.add('after_' + p.split('_')[0].rstrip(':') + ':' + x[len(p):])
        if x in ('ext', 'send', 'event'): a.add('after_' + x)
    a |= {'no:' + x for x in ('after_cond:ext', 'after_cond:selfbal', 'after_ext', 'after_cond:sender', 'after_cond:param') if x not in a}
    a |= {'in_loop'} if any(p['nodeType'] in ('ForStatement', 'WhileStatement') for p in path) else set()
    return sorted('C:' + x for x in a)


def _after(body, start):
    """Outermost statements that begin after the call."""
    if isinstance(body, dict):
        if 'src' in body and 'nodeType' in body and body['nodeType'] != 'Block' and int(body['src'].split(':')[0]) >= start: yield body; return
        for k, v in body.items():
            if k != 'typeDescriptions' and isinstance(v, (dict, list)): yield from _after(v, start)
    elif isinstance(body, list):
        for x in body: yield from _after(x, start)
