"""Reentrancy shapes taken from real attacks that rules_v14 misses (off by default: RULES_V17_REEN=1).

The walk is the one of rules_v14/time_reen_typed.py, which stays frozen; this file only adds decisions on its events.
  REEN_V17_NFT_OUT   an NFT is handed out with safeTransferFrom (the receiver gets control) before the stake it came from is cleared (NBL, 2024-01)
  REEN_V17_MARKET    a lending market sends ETH before it writes the balances that its comptroller reads (Paribus, 2023-04)
  REEN_V17_PRICE     ETH goes to the caller while a slot that the price of another open function is computed from is still old (Sumer 2024-04, MRP 2024-07)
  REEN_V17_ROUTER    the own token balance is measured around a call that the caller steers, and another function takes deposits (RuggedArt, 2024-02)
  REEN_V17_PARTY     the checked party of a deal is read again after the receiver hook, and another function can change it (NFTTrader, 2023-12)
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'rules_v14'))
import time_reen_typed as T

SENDER, PARAM, VALUE, ZERO, XRET = T.SENDER, T.PARAM, T.VALUE, T.ZERO, T.XRET
PIDS = {'REEN_V17_' + k: 'Reentrancy' for k in ('NFT_OUT', 'MARKET', 'PRICE', 'ROUTER', 'PARTY')}


class Run(T.Run):
    """The walk of rules_v14; every event also carries `lock` (a named lock is held) and external calls carry their arguments."""
    held = 0

    def __init__(self, F, con, fn):
        self.known = {}                                                         # parameters that this call site fixes: claimOrUnstake(ids, TX_TYPE.CLAIM), _exit(id, false)
        super().__init__(F, con, fn)

    @staticmethod
    def _const(a):
        if a.get('nodeType') == 'Literal' and a.get('kind') == 'bool': return a.get('value')
        if a.get('nodeType') == 'MemberAccess' and T._type(a.get('expression') or {}).startswith('type(enum'): return a.get('memberName')

    def call(self, e):
        d = self.F.id.get(T._callee(e)[0].get('referencedDeclaration'))
        if d and d.get('nodeType') == 'FunctionDefinition' and d.get('body'):
            for p, a in zip(T._params(d), e.get('arguments') or []):
                c = self._const(a)
                if c is None and a.get('nodeType') == 'Identifier': c = self.known.get(a.get('referencedDeclaration'))
                if c is None: self.known.pop(p['id'], None)
                else: self.known[p['id']] = c
        return super().call(e)

    def _decided(self, c):
        """True / False when the condition only depends on such a parameter, else None."""
        while c.get('nodeType') == 'TupleExpression' and len(c.get('components') or []) == 1: c = c['components'][0]
        if c.get('nodeType') == 'Identifier': return {'true': True, 'false': False}.get(self.known.get(c.get('referencedDeclaration')))
        if c.get('nodeType') == 'UnaryOperation' and c.get('operator') == '!':
            v = self._decided(c['subExpression'])
            return None if v is None else not v
        if c.get('nodeType') == 'BinaryOperation' and c.get('operator') in ('==', '!='):
            a, b = c['leftExpression'], c['rightExpression']
            if a.get('nodeType') != 'Identifier': a, b = b, a
            x, y = self.known.get(a.get('referencedDeclaration')), self._const(b)
            if x is not None and y is not None: return (x == y) == (c['operator'] == '==')

    def stmt(self, s):
        if s['nodeType'] == 'IfStatement':
            v = self._decided(s['condition'])
            if v is not None:
                body = s['trueBody'] if v else s.get('falseBody')
                return self.block(body) if body else False
        return super().stmt(s)

    def _mods(self, f, mods):
        lock = bool(mods and T._LOCK.search((mods[0].get('modifierName') or {}).get('name') or ''))
        self.held += lock
        super()._mods(f, mods)
        self.held -= lock

    def emit(self, k, node, **kw):
        e = super().emit(k, node, **kw)
        e['lock'] = self.held > 0
        if k == 'XCALL' and kw.get('how') == 'TYPED':
            ev, self.ev = self.ev, []                                           # the arguments are read a second time, without leaving events
            e['args'] = [(self._is_this(a), T._type(a), self.expr(a).at) for a in node.get('arguments') or []]
            self.ev = ev
        return e


def _pre(r, c):
    gates = {i for i, s in c['path']}
    return [g for g in r.ev if g['k'] == 'COND' and g['i'] < c['i'] and g['stack'][-1] not in T._MATH and T._compat(g['path'], c['path']) and (g['reverts'] or g['gate'] in gates)]


def _writes(r, c):
    return [w for w in r.ev if w['k'] == 'WRITE' and T._compat(w['path'], c['path'])]


def _free(r, c, pre):
    """Anybody can be the caller, no lock is held at the call, and no check is already spoiled by a write before it."""
    if c['lock'] or not T._open(c, pre) or T._role(r, c['i'], c['path']): return False
    checked = {l for g in pre for l in T._st(g['at'])}
    return not any(w['i'] < c['i'] and w['loc'] in checked for w in _writes(r, c)) and not any(e['k'] == 'ASM_SSTORE' and e['i'] < c['i'] for e in r.ev)


def _public(r):
    """The function has no caller check that always applies."""
    return not any(g['k'] == 'COND' and g['reverts'] and ('AUTH' in g['at'] or 'EOA' in g['at']) for g in r.ev)


def _touch(a, b):
    return a[0] == b[0] and a[1][:len(b[1])] == b[1][:len(a[1])]


def _undone(r, c, w):
    """The outer call reverts after a nested one: a checked subtraction or a new check on the slot, or the balance of the contract is compared again."""
    for e in r.ev:
        if e['i'] <= c['i'] or not T._compat(e['path'], c['path']) and e['k'] != 'WRITE': continue
        if e['k'] == 'WRITE' and e['op'] == '-=' and e['checked'] and _touch(e['loc'], w['loc']): return True
        if e['k'] == 'SUB' and (e['checked'] or e['stack'][-1] in ('sub', 'trySub')) and any(_touch(l, w['loc']) and any(x['k'] == 'READ' and x['loc'] == l and c['i'] < x['i'] < e['i'] for x in r.ev) for l in T._st(e['a'])): return True
        if e['k'] == 'COND' and e['stack'][-1] not in T._MATH | {'sub', 'trySub'} and e['reverts'] and any(_touch(l, w['loc']) for l in T._st(e['at'])) and any(
                x['k'] == 'READ' and _touch(x['loc'], w['loc']) and max(c['i'], e['i'] - 6) < x['i'] < e['i'] for x in r.ev): return True
        if e['k'] == 'COND' and e['reverts'] and e['fid'] == c['fid'] and '==' in r.F.text(e['node']) and XRET in e['at']: return True
    return False


def _bought(r, c):
    """The caller pays for every entry."""
    return any(g['k'] == 'COND' and g['reverts'] and VALUE in g['at'] and T._compat(g['path'], c['path']) for g in r.ev) or any(
        p['k'] in ('PAY', 'LIBPAY') and p['i'] < c['i'] and SENDER in p.get('src', ()) and T._compat(p['path'], c['path']) for p in r.ev)


def _slot(F, l):
    return F.id[l[0]]['name'] + ''.join('[%s]' % k if k[0] != '.' else k for k in l[1])


def _hit(r, pid, c, w, gain, l=None, via=None):
    F = r.F
    return dict(pid='REEN_V17_' + pid, node=c['node'], call_src=c['node']['src'], call_line=F.line(c['node']), write_line=F.line(w['node']), check_line=None,
                slot=_slot(F, l or w['loc']), op=w.get('op'), write_stack=w['stack'], gain=gain, paid=False, via=via, helper=F.id[c['fid']]['name'])


def _nft_out(r):
    F, ev = r.F, r.ev
    for c in ev:
        if c['k'] != 'XCALL' or c['how'] != 'TYPED' or c.get('name') not in ('safeTransferFrom', 'safeBatchTransferFrom') or not c['args'] or not c['args'][0][0]: continue
        n, to = len(c['args']), c['args'][1][2]
        if not to or not to <= {SENDER, PARAM} or c['target'] & {PARAM}: continue
        kind = '1155' if n == 5 else '721' if c['name'] == 'safeTransferFrom' and n in (3, 4) else None
        pre = _pre(r, c)
        if not kind or not _free(r, c, pre): continue
        moved = T._st(c['args'][3][2]) if kind == '1155' else set()
        checked = {l for g in pre for l in T._st(g['at'])}
        writes, bought = _writes(r, c), _bought(r, c)
        if bought and kind == '721': continue
        for w in writes:
            if w['i'] < c['i'] or w['op'] not in ('delete', '=', '-='): continue
            if any(v['i'] < c['i'] and _touch(v['loc'], w['loc']) for v in writes) or _undone(r, c, w): continue
            if bought and 'SENDER' in w['loc'][1]: continue                     # a purchase limit of the caller, at the same price
            if w['op'] == '-=' and w['checked']: continue                       # the outer call underflows
            old = [x for x in ev if x['k'] == 'READ' and x['loc'] == w['loc'] and c['i'] < x['i'] < w['i']]
            if w['op'] == '=' and w['at'] - {ZERO} and (old or w['loc'] not in T._st(w['at'])): continue
            if not [k for k in w['loc'][1] if k[0] != '.']: continue
            if kind == '1155' and any(T._covers(w['loc'], l) for l in moved | {l for l in checked if any(T._st(x['a'] | x['b']) >= {l} and PARAM in x['a'] | x['b'] for x in ev if x['k'] == 'CMP' and x['i'] < c['i'])}):
                return [_hit(r, 'NFT_OUT', c, w, 'the same items leave twice')]
            for p in ev:                                                        # one NFT cannot leave twice, unless it is given back; what else is paid from the stake can
                if p['k'] not in ('PAY', 'LIBPAY') or p['node'] is c['node'] or p.get('pull') or not T._compat(p['path'], c['path']): continue
                name = (T._callee(p['node'])[0].get('memberName') or '')
                if p['asset'] == 'SELF' and not re.search('mint', (p['node'].get('expression') or {}).get('name') or '', re.I) or name in ('safeTransferFrom', 'transferFrom') and SENDER in p.get('src', ()): continue
                if not p['target'] or not p['target'] <= {SENDER, PARAM}: continue
                if p['k'] == 'PAY' and name == 'safeTransferFrom' and F.id: continue                      # another NFT
                amount = p.get('sum') or p['amount']
                paid = [l for l in T._st(amount) if T._covers(w['loc'], l)]
                if p['i'] > c['i']: paid = [l for l in paid if not any(x['k'] == 'READ' and x['loc'] == l and c['i'] < x['i'] < p['i'] for x in ev)]
                if not paid or any(v['i'] < c['i'] and T._covers(v['loc'], l) for v in writes for l in paid): continue
                return [_hit(r, 'NFT_OUT', c, w, 'the payment that goes with the NFT is made twice', paid[0])]
    return []


def _eth_out(r):
    """Plain payments to the caller: no call data (a call with data goes to a router), and no permission asked from another contract before."""
    return [c for c in r.ev if c['k'] == 'XCALL' and c['how'] == 'VALUE' and not c['capped'] and c['target'] and c['target'] <= {SENDER, PARAM}
            and re.search(r"""\(\s*(?:""|''|hex""|new bytes\(0\))?\s*\)$""", r.F.text(c['node'])) and not _asked(r, c['i']) and not T._role(r, c['i'], c['path'])]


def _asked(r, upto=None):
    return any(g['k'] == 'COND' and g['reverts'] and T.ASKED in g['at'] and VALUE not in g['at'] and (upto is None or g['i'] < upto) for g in r.ev)


def _market(r, views):
    for c in _eth_out(r):
        if not T._open(c, _pre(r, c)): continue
        ask = [e for e in r.ev if e['k'] == 'XCALL' and e['how'] == 'TYPED' and e['i'] < c['i'] and re.search(r'Allowed$', e.get('name') or '') and T._st(e['target']) and any(a[0] for a in e['args'])]
        if not ask: continue
        writes = _writes(r, c)
        for w in writes:
            if w['i'] < c['i'] or w['loc'][0] not in views or not [k for k in w['loc'][1] if k in ('SENDER', 'PARAM')]: continue
            if any(v['i'] < c['i'] and v['loc'] == w['loc'] for v in writes): continue
            return [_hit(r, 'MARKET', c, w, 'the comptroller still sees the old position')]
    return []


def _price(r, runs):
    F = r.F
    for c in _eth_out(r):
        if c['lock'] or not T._open(c, _pre(r, c)): continue
        writes = _writes(r, c)
        for w in writes:
            if w['i'] < c['i'] or T.TS in w['at']: continue
            if any(v['i'] < c['i'] and v['loc'][0] == w['loc'][0] for v in writes): continue
            for q in runs:
                if not _public(q) or _asked(q) or T._role(q, len(q.ev), ()): continue
                for p in q.ev:
                    if not (p['k'] == 'PAY' and p['asset'] == 'ETH' and p['target'] and p['target'] <= {SENDER, PARAM} or T._credits(p)): continue
                    at = p['at'] if p['k'] == 'WRITE' else p['amount']
                    if 'BAL' in at and (p['k'] != 'WRITE' or VALUE in at) and (at & {PARAM, VALUE, XRET} or any('SENDER' in l[1] or 'PARAM' in l[1] for l in T._st(at))) and any(l[0] == w['loc'][0] and not (l[1] and l[1][-1] == 'SENDER') and (not l[1] or l[1] == ('CONST',)) for l in T._st(at)):
                        return [_hit(r, 'PRICE', c, w, 'price of %s is out of step' % (q.fn.get('name') or 'fallback'), via=q.fn['src'])]
    return []


def _router(r, runs):
    ev = r.ev
    for c in ev:
        if c['k'] != 'XCALL' or c['how'] != 'TYPED' or c['lock'] or not any('bytes' in t and PARAM in at for this, t, at in c['args']) or re.search(r'permit|onERC|verify', c.get('name') or '', re.I): continue
        if not _free(r, c, _pre(r, c)) or T._version_lock(r, c): continue
        for x in ev:
            for y in ev:
                if x['k'] != 'OWNBAL' or y['k'] != 'OWNBAL' or not x['i'] < c['i'] < y['i'] or x['token'] != y['token'] or not x['token'] or x['token'] & {PARAM, SENDER}: continue
                X, Y = 'OWNBAL:%d' % x['i'], 'OWNBAL:%d' % y['i']
                if not any(s['k'] == 'SUB' and Y in s['a'] and X in s['b'] for s in ev): continue
                if not any(g['k'] == 'COND' and g['i'] > y['i'] and Y in g['at'] for g in ev) and not any(T._credits(w) and Y in (w['at'] if w['k'] == 'WRITE' else w['amount']) for w in ev): continue
                if any(p['k'] in ('PAY', 'LIBPAY') and p['i'] > y['i'] and p['asset'] != 'SELF' and Y in p['amount'] for p in ev): continue       # the measured tokens leave again
                for q in runs:
                    if q is r or not _public(q): continue
                    for p in q.ev:
                        if p['k'] in ('PAY', 'LIBPAY') and p.get('pull') and p['asset'] == x['token']:
                            for w in q.ev:
                                if T._credits(w) and w['k'] == 'WRITE' and any(k == 'SENDER' for k in w['loc'][1]) and T._compat(w['path'], p['path']):
                                    return [_hit(r, 'ROUTER', c, w, 'a deposit made inside the call counts as payment', via=q.fn['src'])]
    return []


def _party(r, runs):
    ev = r.ev
    for c in ev:
        if c['k'] != 'XCALL' or c['lock']: continue
        if not (c['how'] == 'VALUE' and not c['capped'] and c['target'] <= {SENDER, PARAM} or c['how'] == 'TYPED' and c.get('name') in ('safeTransferFrom', 'safeBatchTransferFrom') and c['args'] and c['args'][0][0]): continue
        checked = {l for g in ev if g['k'] == 'COND' and g['i'] < c['i'] and g['reverts'] and 'AUTH' in g['at'] for l in T._st(g['at']) if l[1]}
        for p in ev:
            if p['k'] != 'PAY' or p['i'] < c['i'] or not p.get('src'): continue
            for l in checked & T._st(p['src']):
                if not any(x['k'] == 'READ' and x['loc'] == l and c['i'] < x['i'] < p['i'] for x in ev): continue
                spent = {w['loc'][0:1] + w['loc'][1][-1:] for w in ev if w['k'] == 'WRITE' and w['i'] < c['i']}
                for q in runs:
                    if q is r: continue
                    for w in q.ev:
                        if w['k'] != 'WRITE' or w['loc'][0] != l[0] or w['loc'][1][-1:] != l[1][-1:] or len(w['loc'][1]) != len(l[1]) or not w['at'] or not w['at'] <= {PARAM}: continue
                        if any(g['k'] == 'COND' and g['i'] < w['i'] and g['reverts'] and ({m[0:1] + m[1][-1:] for m in T._st(g['at'])} & spent or T.OWNER in g['at']) for g in q.ev) or T._role(q, w['i'], w['path']): continue
                        return [_hit(r, 'PARTY', c, w, 'the other party is changed after it was checked', l, via=q.fn['src'])]
    return []


def _views(F, con):
    """State variables that can be read from outside."""
    out = set()
    for i in con.get('linearizedBaseContracts') or [con['id']]:
        for n in (F.id.get(i) or {}).get('nodes', []):
            if n.get('nodeType') == 'VariableDeclaration' and n.get('visibility') == 'public': out.add(n['id'])
            if n.get('nodeType') == 'FunctionDefinition' and n.get('body') and n.get('stateMutability') in ('view', None) and n.get('visibility') in ('public', 'external'):
                todo = [n['body']]
                while todo:
                    x = todo.pop()
                    if isinstance(x, list): todo += x
                    elif isinstance(x, dict):
                        if x.get('nodeType') == 'Identifier': out.add(x.get('referencedDeclaration'))
                        todo += [v for v in x.values() if isinstance(v, (list, dict))]
    return out


def findings(asts, sources, version, errors=None):
    F, out, seen = T.File(asts, sources, version), [], set()
    for con in F.top:
        runs = []
        for f in T.entries(F, con):
            try: runs.append(Run(F, con, f))
            except (OverflowError, RecursionError): continue
            except Exception as x:
                if errors is None: raise
                errors.append('%s.%s %s %s' % (con['name'], f.get('name'), type(x).__name__, x))
        views = _views(F, con)
        for r in runs:
            f = r.fn
            for h in _nft_out(r) + _market(r, views) + _price(r, runs) + _router(r, runs) + _party(r, runs):
                if (h['pid'], f['id']) in seen: continue
                seen.add((h['pid'], f['id']))
                h.pop('node')
                out.append(dict(h, contract=con['name'], function=f.get('name') or f.get('kind') or 'fallback', line=F.line(f), fsrc=f['src'], nparams=len(T._params(f))))
    return out


def enabled():
    return os.environ.get('RULES_V17_REEN', '0') == '1'


def analyze(sources, compiler=None, remappings=(), timeout=120):
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'rules_v13'))
    import ur_typed as U
    sys.setrecursionlimit(max(8000, sys.getrecursionlimit()))
    why = 'no_solc_for_pragma'
    for v in U.candidate_versions(sources, compiler):
        asts, why = U._solc(v, sources, remappings, timeout)
        if asts:
            names = list(sources)
            return findings([asts[n] for n in names], [sources[n] for n in names], v, []), 'ok %d.%d.%d' % v
    return None, why


def detect(sources, on=None, **kw):
    return (analyze(sources, **kw)[0] or []) if (enabled() if on is None else on) else []
