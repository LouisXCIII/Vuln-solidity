"""int_dos.py (2026-12-22) - rules v14: narrow IntegerOU and DoS alerts.

symwalk.py runs every public / external function of a deployable contract symbolically on solc's typed AST. An alert is given only when z3
finds values with which a stranger (no role, not stored anywhere) gets through the whole function. Storage holds ordinary values: amounts
below 2**128, ether below 2**90. Anything that is not understood makes the path silent.
  INT_V14_BYPASS      `+`, `*` or a narrowing cast wraps, a later condition passes only because of that, and the factor or summand itself is
                      still paid out or stored                         (BeautyChain batchTransfer, SmartMesh transferProxy, Poolz)
  INT_V14_UNDERFLOW   `slot -= v` wraps and is stored: v is not bounded at all, or only by a slot of another shape (balance, not allowance)
  INT_V14_LOCK        an addition wraps the end of the caller's own time lock into the past
  DOS_V14_KING        a payment that must succeed goes to the stored address that the function then replaces with msg.sender
  DOS_V14_PAYLOOP     one transaction pays several entries of a list that anybody can join, and one refusal reverts all of them
  DOS_V14_BALANCE_EQ  the function requires address(this).balance to equal a value; ether can be forced in
  DOS_V14_TIMER       a stranger resets the time stamp of another address that this address has to wait for
Silent on purpose: values only an owner chooses, loops that only run out of gas (class DoSGas), wraps that change nothing later.

Flag RULES_V14_INT_DOS (default 0). Off: detect() returns [].
  facts, status = analyze({'a.sol': source})        # {'a.sol': [finding, ...]} or (None, reason) = abstain
Needs z3-solver. The solver has a work limit, and a file a time limit (LIMIT); both can only turn an alert into silence.
"""
import os
import re
import time
import z3
import facts as F
import symwalk as S
from symwalk import bv, names, W, MAXU

CLASS = {'INT_V14_BYPASS': 'IntegerOU', 'INT_V14_UNDERFLOW': 'IntegerOU', 'INT_V14_LOCK': 'IntegerOU',
         'DOS_V14_KING': 'DoS', 'DOS_V14_PAYLOOP': 'DoS', 'DOS_V14_BALANCE_EQ': 'DoS', 'DOS_V14_TIMER': 'DoS'}
_TEST = re.compile(r'^(?:test|mock)|(?:test|mock)s?$|faucet|testnet', re.I)
_TOKEN = {'transfer', 'transferFrom', 'safeTransfer', 'safeTransferFrom', 'balanceOf', 'allowance', 'approve', 'decimals', 'totalSupply', 'mint', 'burn'}
STAT = []
LIMIT = 20                                                                   # seconds per contract file; what is not finished by then stays silent
SHORT = 3600
_INIT = re.compile(r'^_*(?:init|setup|constructor)|initiali[sz]e', re.I)
SENDER, ORIGIN, THIS = (z3.BitVec('W:' + x, W) for x in ('sender', 'origin', 'this'))


def enabled():
    return os.environ.get('RULES_V14_INT_DOS', '0') == '1'


def split_atoms(c):
    return [x for k in c.children() for x in split_atoms(k)] if z3.is_and(c) else [c]


def world(x, p, extra=()):
    """Realistic storage and a caller without any role. -> constraints, or None when the path depends on something that is not understood."""
    allc = p.cons + p.few + list(p.defs.values()) + list(extra)
    vs = set().union(*[names(c) for c in allc])
    out = [ORIGIN == SENDER, SENDER != THIS, z3.UGT(SENDER, bv(2 ** 100)), z3.ULT(SENDER, bv(2 ** 160)), z3.ULT(THIS, bv(2 ** 160)), z3.UGT(THIS, bv(2 ** 100))]
    seers = {v.z.decl().name() for e in p.exts if e.get('sees') and e['name'] not in _TOKEN for v in [e['ret']] if v is not None and v.z is not None and z3.is_const(v.z)}
    zero = set()
    for c in p.cons:
        n = names(c)
        if any(v[:2] == 'U:' or v[:2] == 'S:' and 'H:' in v for v in n) or n & seers:   # a stored digest ties the arguments to an earlier call
            return None
        if any(v[:2] == 'H:' for v in n) and any(v[:2] in ('S:', 'E:') for v in n):
            return None
        for a in atoms(c):
            if a.decl().kind() == z3.Z3_OP_EQ and z3.is_bv(a.arg(0)):
                l, r = a.children()
                for l, r in ((l, r), (r, l)):
                    if z3.is_bv_value(r) and r.as_long() and z3.is_const(l) and l.decl().name().startswith('S:') and 'W:sender' in l.decl().name():
                        zero.add(l.decl().name())
    for v in sorted(vs):
        ts, k = x.types.get(v, ''), v[:2]
        z = z3.BitVec(v, W)
        if k == 'S:' and re.split(r'[\[.]', v[2:])[0] in x.never:
            out.append(z3.Not(z3.Bool(v)) if ts == 'bool' else z == 0)
            continue
        if ts == 'bool':
            if k == 'S:' and re.search(r'W:(sender|origin)', v):
                out.append(z3.Not(z3.Bool(v)))
            continue
        if v == 'V:value':
            out.append(z3.ULT(z, bv(2 ** 90)))
        elif v == 'T:now':
            out += [z3.UGT(z, bv(1500000000)), z3.ULT(z, bv(2000000000))]
        elif v == 'T:number':
            out += [z3.UGT(z, bv(4000000)), z3.ULT(z, bv(30000000))]
        elif ts.startswith('address') or ts.startswith('contract'):
            if k in ('S:', 'E:'):
                out.append(z != SENDER)
        elif k == 'S:' and not re.search(r'#\d+$', v) or k == 'E:' and '#' not in v or k == 'E:' and S.int_type(ts):
            out.append(z3.ULT(z, bv(2 ** 32 if v.endswith('.length') else 2 ** 90 if 'ethbal' in v else 2 ** 128)))
            if v in zero:
                out.append(z == 0)
        elif k == 'P:' and v.endswith('.length'):
            out.append(z3.ULT(z, bv(2 ** 12)))
    for e in p.exts:
        if not e.get('view'):
            for a in e['args']:
                if a is not None and a.z is not None and z3.is_bv(a.z) and any(n[:2] in ('P:', 'R:') and S.int_type(x.types.get(n, 'uint256')) for n in names(a.z)):
                    out.append(z3.ULT(a.z, bv(2 ** 96)))
    for s in p.sends:
        out.append(z3.ULT(s['amount'], bv(2 ** 90)))
    return out


def atoms(c, memo={}):
    k = c.get_id()
    if k in memo:
        return memo[k][1]
    top, todo, out = c, [c], []
    while todo:
        c = todo.pop()
        if z3.is_and(c) or z3.is_or(c) or z3.is_not(c) or z3.is_implies(c):
            todo += c.children()
        else:
            out.append(c)
    memo[k] = (top, out)
    return out


def defs(p):
    return [z3.BitVec(k, W) == v for k, v in p.defs.items()]


def easy(e, memo={}):
    """No multiplication or division by something that is not a constant."""
    k = e.get_id()
    if k not in memo:
        hardop = e.decl().kind() in (z3.Z3_OP_BMUL, z3.Z3_OP_BUDIV, z3.Z3_OP_BUREM, z3.Z3_OP_BSDIV, z3.Z3_OP_BSREM, z3.Z3_OP_BUDIV_I, z3.Z3_OP_BUREM_I)
        memo[k] = (e, not hardop and all(easy(c) for c in e.children()))
    return memo[k][1]


def quick(cs):
    cs = [c for c in cs if easy(c)]
    s = z3.SolverFor('QF_BV')
    s.set('rlimit', 1000000)
    s.set('timeout', 2500)
    s.add(*cs)
    return s.check() == z3.unsat


def need(p, cs):
    """Definitions of the results that the conditions cs use."""
    todo, out = [n for c in cs for n in names(c)], {}
    while todo:
        n = todo.pop()
        if n in p.defs and n not in out:
            out[n] = z3.BitVec(n, W) == p.defs[n]
            todo += names(p.defs[n])
    return list(out.values())


def solve(cs, ms=800, fixed=()):
    if fixed:
        cs = [z3.substitute(c, *fixed) for c in cs] + [a == b for a, b in fixed]
    s = z3.SolverFor('QF_BV')
    s.set('rlimit', 4000000)                                                 # both limits only ever turn an answer into silence
    s.set('timeout', 1500)
    s.add(*cs)
    t = time.time(); r = s.check(); STAT.append((round(time.time() - t, 2), str(r)))
    return s.model() if r == z3.sat else None


def pins(p, op):
    """Prices and rates that multiply or divide: try a few ordinary values, the solver is slow on two free factors."""
    vs = set()
    for o in ([op] if op else []) + p.ops:
        if o['op'] == '*':
            for t in (o['a'], o['b']):
                vs |= {n for n in names(t) if n[:2] in ('S:', 'E:')}
    todo = list(p.cons) + list(p.defs.values())
    seen = set()
    while todo:
        e = todo.pop()
        if e.get_id() in seen:
            continue
        seen.add(e.get_id())
        if e.decl().kind() in (z3.Z3_OP_BUDIV, z3.Z3_OP_BUREM, z3.Z3_OP_BMUL, z3.Z3_OP_BUDIV_I, z3.Z3_OP_BUREM_I):
            for t in (e.children() if e.decl().kind() == z3.Z3_OP_BMUL else e.children()[1:]):
                vs |= {n for n in names(t) if n[:2] in ('S:', 'E:')}
        todo += e.children()
    size = [(z3.BitVec(n, W), bv(2)) for n in names(op['a']) | names(op['b']) if n.endswith('.length')] if op else []
    if not vs:
        return [size] if size else [[]]
    return [[(z3.BitVec(n, W), bv(v)) for n in vs] + size for v in (10 ** 15, 2, 1000)]


def possible(p, w, extra=(), lax=False):
    """Can a stranger finish this path? A model, or None."""
    base = p.cons + p.few + need(p, p.cons) + w + list(extra)
    if quick(base):
        return None
    todo = [x for x in pins(p, None) if x] + [[]]
    for pin in todo[:1] + todo[-1:] if lax else todo:
        m = solve(base, 800, pin)
        if m is not None:
            return m
        if lax and STAT[-1][1] == 'unknown':                                 # prices and shares can defeat the solver; who may call is decided by simple conditions
            return solve([c for c in base if easy(c)])
    return None


def locals_of(p, r):
    """Names of all results that are computed from result r, r included."""
    out, grew = {r}, True
    while grew:
        grew = False
        for k, v in p.defs.items():
            if k not in out and names(v) & out:
                out.add(k); grew = True
    return out


def integer(x, p, w, timed=()):
    """[(pid, op, evidence)] on one path."""
    out = []
    if not p.ops or quick(p.cons + p.few + need(p, p.cons) + w):             # nobody can take this path
        return out
    plain = lambda o: o['op'] == '-' and z3.is_const(o['a']) and z3.is_const(o['b'])
    for op in sorted(p.ops, key=lambda o: (not plain(o), o['seq'])):         # the cheap questions first
        k = op['node']['src'], op['fn']['id']
        x.tries[k] = x.tries.get(k, 0) + 1
        if x.tries[k] > 6 or x.slow > 3:
            continue
        seen = len(STAT)
        STAT.append((0, ''))
        pv = [n for n in names(op['a']) | names(op['b']) if n[:2] == 'P:' and S.int_type(x.types.get(n, 'uint256')) and not n.endswith('.length')]
        # follow earlier results back to parameters
        todo = [n for n in names(op['a']) | names(op['b']) if n[:2] == 'R:']
        back = set()
        while todo:
            n = todo.pop()
            if n in back:
                continue
            back.add(n)
            for q in names(p.defs[n]):
                if q[:2] == 'R:': todo.append(q)
                elif q[:2] == 'P:' and S.int_type(x.types.get(q, 'uint256')) and not q.endswith('.length'): pv.append(q)
        if not pv:
            continue
        r = op['r'].decl().name()
        big = z3.Or(*[z3.UGE(z3.BitVec(n, W), bv(2 ** (200 if op['op'] != 'cast' and op['bits'] == 256 else op['bits'] - 2))) for n in pv])
        fam = locals_of(p, r)
        later = [c for c in p.cons[op['ncons']:] if names(c) & fam]
        stored = [q for q in p.writes if q['seq'] > op['seq'] and q['val'].z is not None and z3.is_const(q['val'].z) and names(q['val'].z) == {r}]
        kept = [('write', q) for q in p.writes if q['val'].z is not None and used(p, q['val'].z, r) & set(pv)]
        kept += [('send', q) for q in p.sends if used(p, q['amount'], r) & set(pv)]
        kept += [('ext', q) for q in p.exts if not q.get('view') and any(a is not None and a.z is not None and used(p, a.z, r) & set(pv) for a in q['args'])]
        core = p.cons + p.few + [op['wrap']]
        core += [z3.Not(o['wrap']) for o in p.ops if o is not op and o['op'] != 'cast' and o['seq'] < op['seq'] and not param_in(p, o)]    # stored amounts are consistent with each other
        if op['op'] == 'cast' and op['bits'] >= 96:
            big = z3.And(big, z3.UGE(op['a'], bv(2 ** 130)))                 # a balance bounds it: no real token has that many units
        if op['op'] == '-':
            big = z3.UGE(op['b'], bv(2 ** (200 if op['bits'] == 256 else op['bits'] - 2)))
        base = core + need(p, core) + w
        if not (op['op'] in ('+', '*', 'cast') and later and kept or stored):
            continue
        near = [c for c in core if names(c) & set(pv)]                       # most guarded operations are refuted by the checks on the argument itself
        if quick(near + need(p, near) + [op['wrap'], big]) and (op['op'] != '-' or not stored or stored[0]['loc'].count('[') == 0):
            continue
        if op['op'] == 'cast' and any('>>' in str((n.get('operator'))) for n in F._walk(x.entry)) or op['op'] == 'cast' and '>>' in x.u.text(op['fn']):
            continue
        if op['op'] in ('+', '*') and not 64 < op['bits'] < 256 and later and kept and any(k != 'ext' for k, _ in kept) and not too_big(x, p, pv, op):
            for pin in pins(p, op):
                m = solve(base + [big], 800, pin)
                if m is None:
                    continue
                sub = [(z3.BitVec(k, W), op['true'] if k == r and op['true'] is not None else bv(MAXU)) for k in fam]
                hit = [c for c in later if z3.is_false(z3.simplify(m.eval(z3.substitute(c, *sub), model_completion=True)))]
                if hit:
                    out.append(('INT_V14_BYPASS', op, dict(check=str(hit[0])[:200], kept=[k for k, _ in kept], model=show(m, x))))
                break
        x.slow += sum(1 for a, b in STAT[seen:] if b == 'unknown')
        if op['op'] == '-' and z3.is_const(op['a']) and op['a'].decl().name()[:2] == 'S:' and stored:
            q = stored[0]
            keys = q['loc'].count('[')
            m, why = second(x, p, w, op, q, base) if keys else (None, '')
            if m is None and keys and STAT[-1][1] != 'unknown':                # totalSupply -= v is a matter of the balance
                m, why = solve(base + [big]), 'free'
            if m is not None:
                out.append(('INT_V14_UNDERFLOW', op, dict(slot=q['loc'], why=why, later=len(later), model=show(m, x))))
        own = names(op['a']) | names(op['b'])
        if op['op'] == '+' and stored and general(stored[0]['loc']) in timed and 'W:sender' in stored[0]['loc'] and (
                stored[0]['loc'] in own or any(n[:2] == 'P:' and n in names(c) for n in own for c in p.req)):    # a lock that already runs, or a minimum duration
            m = solve(base + [big])
            if m is not None:
                out.append(('INT_V14_LOCK', op, dict(slot=stored[0]['loc'], model=show(m, x))))
    return out


def used(p, z, r):
    """Parameters that reach z without going through result r."""
    out, todo, seen = set(), list(names(z)), set()
    while todo:
        n = todo.pop()
        if n in seen or n == r:
            continue
        seen.add(n)
        if n in p.defs:
            todo += names(p.defs[n])
        else:
            out.add(n)
    return out


def param_in(p, o):
    return any(n[:2] == 'P:' for t in (o['a'], o['b']) for n in used(p, t, ''))


def second(x, p, w, op, q, base):
    """`a[k] -= v` where v is bounded only by a slot of another shape (balance checked, allowance not, or the other way round)."""
    b = op['b']
    if not (z3.is_const(b) and b.decl().name()[:2] == 'P:'):
        return None, ''
    keys = re.findall(r'\[((?:W:sender)|P:[\w.\[\]#]+?)\]', q['loc'])
    if len(keys) != q['loc'].count('[') or any(k != 'W:sender' and not x.types.get(k, '').startswith('address') for k in keys):
        return None, ''                                                      # totalSupply[id] -= v is covered by the balance of the holder
    lim = set()
    for c in p.cons:
        for a in atoms(c):
            n = set(names(a))
            for r in [r for r in n if r in p.defs]:
                n |= used(p, z3.BitVec(r, W), '')
            if b.decl().name() in n:
                lim |= {n for n in n if n[:2] == 'S:'}
    own = q['loc'].count('[')
    above = [z3.UGT(b, z3.BitVec(n, W)) for n in lim if '[' not in n]        # an id counter that the amount merely exceeds is not a bound
    lim = {n for n in lim if '[' in n}
    if own == 1 and any(n.count('[') > 1 and not re.match(r'S:\w*(?:allow|approv)', n, re.I) for n in lim):
        return None, ''                                                      # weight[a] is the sum of shares[a][x]; an allowance is no part of a sum
    if not lim or any(n.count('[') == own for n in lim) or own not in (1, 2) or any(n.count('[') not in (1, 2) for n in lim):
        return None, ''
    m = solve(base + above, 800, [(b, bv(10 ** 18))] + pins(p, None)[-1])    # an ordinary amount turns fees on it into constants
    if m is None:
        m = solve(base + above)
    return m, 'other slot ' + ' '.join(sorted(lim))


def show(m, x):
    return {d.name(): str(m[d]) for d in m.decls() if d.name()[:2] in ('P:', 'S:', 'V:', 'E:')}


def general(ref):
    """Location name with the innermost variable part of each index replaced: S:players[0] -> S:players[*]."""
    out, d = '', 0
    for ch in ref:
        if ch == '[':
            d += 1
            if d == 1: out += '[*'
        elif ch == ']':
            d -= 1
            if d == 0: out += ']'
        elif d == 0:
            out += ch
    return out


def var_of(v):
    z = v.z if v is not None else None
    if z is None:
        return None
    z = z3.simplify(z)
    return z.decl().name() if z3.is_const(z) and not z3.is_bv_value(z) else None


def too_big(x, p, pv, op):
    """A wrap needs an amount near 2**256. Would a loop that runs that often, or a token transfer of it, then stop the function?"""
    for c in p.cons:
        for a in atoms(c):
            if a.decl().kind() in (z3.Z3_OP_EQ, z3.Z3_OP_ULT, z3.Z3_OP_ULEQ, z3.Z3_OP_UGT, z3.Z3_OP_UGEQ):
                t = str(a)
                if any(re.search(r'Extract\(\s*255,\s*\d,\s*%s\)|ULT\([1-9], %s\)|ULE\([2-9], %s\)' % ((re.escape(n),) * 3), t) for n in pv):
                    return True
    body = x.u.text((x.entry.get('body') or x.entry))
    return any(re.search(r'\w*[tT]ransferFrom\s*\([^;]*\b%s\b' % re.escape(n[2:]), body) for n in pv if re.fullmatch(r'P:\w+', n))


def never(leaf):
    """Mappings that no function writes: every entry is zero."""
    out = {i: d for i, d in leaf.state.items() if F.tstr(d).startswith('mapping')}
    for con in leaf.line:
        for g in con.get('nodes', []):
            for n in F._walk(g):
                t = n['nodeType']
                if t == 'InlineAssembly':
                    return set()
                at = [n.get('leftHandSide')] if t == 'Assignment' else [n.get('subExpression')] if t == 'UnaryOperation' and n.get('operator') in ('++', '--', 'delete') else \
                    [n.get('expression')] + (n.get('arguments') or []) if t == 'FunctionCall' else [n.get('initialValue')] if t == 'VariableDeclarationStatement' else \
                    [n.get('expression')] if t == 'Return' else []
                for e in at:
                    # a call or a declaration only matters when it hands on storage, not the number read from it
                    if e and (t in ('Assignment', 'UnaryOperation') or t == 'FunctionCall' and e is n.get('expression') or 'storage' in F.tid(e)):
                        for m in F._walk(e):
                            out.pop(m.get('referencedDeclaration'), None)
    return {d['name'] for d in out.values()}


def once(p):
    """`require(!done); done = true;`: an initializer, for whoever comes first."""
    for q in p.writes:
        if '[' not in q['loc'] and q['old'] is not None and q['old'].z is not None and z3.is_bool(q['old'].z) and z3.is_const(q['old'].z) and q['val'].z is not None and z3.is_bool(q['val'].z):
            n = q['old'].z.decl().name()
            if any(n in names(c) for c in p.req) and not q['val'].z.eq(q['old'].z):
                return True
    return False


def listed(x, p):
    """Does the path need an address argument that the contract already knows (equal to a stored address, or flagged in a mapping)?"""
    for c in p.cons:
        for a in split_atoms(c):
            if a.decl().kind() == z3.Z3_OP_EQ and z3.is_bv(a.arg(0)):
                n = [v.decl().name() for v in a.children() if z3.is_const(v) and not z3.is_bv_value(v)]
                if len(n) == 2 and any(v[:2] == 'P:' for v in n) and any(v[:2] == 'S:' and x.types.get(v, '').startswith(('address', 'contract')) for v in n):
                    return True
            elif z3.is_const(a) and a.decl().name()[:2] == 'S:' and '[P:' in a.decl().name():
                return True
    return False


def hard(p, s):
    """Does a refusal of the receiver undo the whole transaction?"""
    if s['ok'] is None:
        return True
    n = s['ok'].decl().name()
    cs = [c for c in p.req if n in names(c)]                                 # `if (!ok) credit[x] += v` is not a refusal
    return bool(cs) and solve(cs + [z3.Not(s['ok'])], 500) is None


def reach(leaf, f):
    """All functions and modifiers that entry f can run."""
    out, todo = {}, [f]
    while todo:
        g = todo.pop()
        if g['id'] in out:
            continue
        out[g['id']] = g
        for n in F._walk(g):
            if n['nodeType'] in ('Identifier', 'MemberAccess'):
                r = n.get('referencedDeclaration')
                h = leaf.resolve(r) or leaf.u.modifiers.get(r)
                if h is not None and h.get('body') and h['id'] not in out:
                    todo.append(leaf.mods.get(h['name'], h) if h['nodeType'] == 'ModifierDefinition' else h)
    return list(out.values())


def relevant(leaf, f, old):
    """Which shapes can entry f hold at all? A cheap look at the tree before the slow walk."""
    out, sends, me, king, clock = set(), set(), False, False, False
    number = any(re.search(r'int\d*', F.tstr(p)) for p in F.params_of(f))
    fs, calls, loops = reach(leaf, f), {}, []

    def low(n):
        return n['nodeType'] == 'FunctionCall' and re.match(r't_function_(barecall|bare|send|transfer)[_$]', F.tid(F.callee(n)[0])) is not None
    for g in fs:
        math = S._SAFE.match(g.get('name') or '') is not None
        calls[g['id']] = set()
        for n in F._walk(g):
            t = n['nodeType']
            if t in ('Identifier', 'MemberAccess'):
                h = leaf.resolve(n.get('referencedDeclaration'))
                if h is not None:
                    calls[g['id']].add(h['id'])
                clock |= n.get('memberName') == 'timestamp' or n.get('name') == 'now'
            if t == 'BinaryOperation' and n['operator'] in ('+', '-', '*') and old and not math and 'int_const' not in F.tstr(n) and number:
                out.add('int')
            elif t == 'Assignment':
                if n['operator'] in ('+=', '-=', '*=') and old and number:
                    out.add('int')
                l, r = F.strip_tuple(n['leftHandSide']), F.unwrap(n['rightHandSide']) or {}
                if F.tstr(l).startswith('address'):
                    me |= r.get('memberName') == 'sender' or r.get('nodeType') in ('Identifier', 'FunctionCall')
                    king |= l.get('nodeType') != 'IndexAccess'
                me |= r.get('kind') == 'structConstructorCall'
                if old and number and F.tid(l.get('baseExpression') or {}).startswith('t_mapping$_t_address_') and F.tstr(l).startswith('uint'):
                    out.add('lock')
                if l.get('nodeType') == 'IndexAccess' and 't_mapping$_t_address_' in F.tid(l['baseExpression']) and (F.unwrap(l.get('indexExpression')) or {}).get('nodeType') == 'Identifier' \
                        and any(x.get('memberName') == 'timestamp' or x.get('name') == 'now' for x in F._walk(n['rightHandSide'])) and any(F.tstr(p).startswith('address') for p in F.params_of(f)):
                    out.add('timer')
            elif t == 'BinaryOperation' and n['operator'] == '==' and re.search(r'\bbalance\b', leaf.u.text(n)):
                out.add('equal')
            elif t == 'UncheckedBlock' and number and any(x['nodeType'] in ('BinaryOperation', 'Assignment') and x['operator'] in ('+', '-', '*', '+=', '-=', '*=') for x in F._walk(n)):
                out.add('int')
            elif t == 'FunctionCall':
                if n.get('kind') == 'typeConversion' and number and re.match(r'uint(8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128)$', F.tstr(n)) and re.match(r'uint', F.tstr(n['arguments'][0])):
                    out.add('int')
                if low(n):
                    sends.add(g['id'])
                me |= 'arraypush' in F.tid(F.callee(n)[0]) or (n.get('expression') or {}).get('memberName') == 'push'
            elif t in ('ForStatement', 'WhileStatement', 'DoWhileStatement'):
                loops.append(n)
    grew = True                                                              # functions from which a payment is reached
    while grew:
        grew = False
        for k, v in calls.items():
            if k not in sends and v & sends:
                sends.add(k); grew = True
    if sends and king and me: out.add('king')
    for n in loops:
        if any(low(x) or x['nodeType'] in ('Identifier', 'MemberAccess') and (leaf.resolve(x.get('referencedDeclaration')) or {}).get('id') in sends for x in F._walk(n)):
            out.add('pay')
    if me: out.add('join')
    if clock: out.add('clock')
    return out


def findings(unit, version, fresh=None):
    """fresh(function node) -> letters 'i' / 'd' for functions worth a look (a measurement run skips text it has seen before); None = all."""
    out, end = [], time.time() + LIMIT
    for con in unit.leaves:
        if _TEST.search(con['name']):
            continue
        leaf = F.Leaf(unit, con)
        runs = []
        kinds = {f['id']: relevant(leaf, f, version < (0, 8, 0)) for f in leaf.entries}
        if fresh:
            marks = {f['id']: set().union(*[fresh(g) for g in reach(leaf, f)]) for f in leaf.entries}
            if not any('d' in m for m in marks.values()):
                kinds = {k: v & {'int'} for k, v in kinds.items()}
            kinds = {k: v if 'i' in marks[k] else v - {'int'} for k, v in kinds.items()}
        every = set().union(*kinds.values() or [set()])
        want = {'int', 'king', 'equal'} | ({'pay', 'join'} if 'pay' in every else set()) | ({'timer', 'lock', 'clock'} if every & {'timer', 'lock'} else set())
        blank = never(leaf)
        for f in leaf.entries:
            if time.time() > end - LIMIT / 2:
                break
            if not kinds[f['id']] & want:
                continue
            try:
                x = S.Exec(leaf, f, version < (0, 8, 0)); x.never = blank
            except (S.Budget, RecursionError):
                continue
            runs.append((f, x))

        def add(pid, f, node, **ev):
            name, line = unit.where(node); fname, fline = unit.where(f)
            h = dict(pid=pid, fn_file=fname, contract=con['name'], function=f.get('name') or f.get('kind') or 'fallback', line=line, fn_line=fline, fsrc=f['src'],
                     csrc=con['src'], nsrc=node['src'], nparams=len(F.params_of(f)), text=unit.text(node)[:200], ev=ev)
            if not any(o['pid'] == pid and o['fsrc'] == h['fsrc'] and o['line'] == line for o in out):
                out.append(h)
        opened = {}                                                          # generalized slot -> functions where a stranger stores himself
        timers, locks, tried = {}, [], set()
        timed = set()                                                        # slots that some function compares with the clock
        for f, x in runs:
            for p in x.paths:
                for c in p.cons:
                    n = used(p, c, '')
                    if 'T:now' in n:
                        timed |= {general(v) for v in n if v[:2] == 'S:'}
        paid = {general(v) for f, x in runs for p in x.paths for v in [var_of(s['target']) for s in p.sends] if v}
        for f, x in runs:
            for p in x.paths:
                if time.time() > end:
                    break
                fire = [q for q in p.writes if q['val'].z is not None and z3.is_bv(q['val'].z) and used(p, q['val'].z, '') & {'W:sender', 'T:now'}]
                if not (p.ops or p.sends or fire):
                    continue
                w = world(x, p)
                if w is None:
                    continue
                p.w = w
                if any(n in names(o['a']) | names(o['b']) for o in p.ops for n in x.types if n[:2] == 'P:') or any(names(o['a']) | names(o['b']) for o in p.ops):
                    if once(p) or _INIT.search(f.get('name') or ''):
                        continue
                    for pid, op, ev in integer(x, p, w, timed):
                        if pid == 'INT_V14_LOCK':
                            locks.append((f, op, ev)); continue
                        add(pid, f, op['node'], fn=op['fn'].get('name'), opr=op['op'], **ev)
                interesting = [q for q in p.writes if q['val'].z is not None and z3.is_bv(q['val'].z) and used(p, q['val'].z, '') & {'W:sender', 'T:now'}]
                interesting = [q for q in interesting if z3.simplify(q['val'].z).eq(SENDER) or 'T:now' in used(p, q['val'].z, '')]
                interesting = [q for q in interesting if general(q['loc']) in (timed if 'T:now' in used(p, q['val'].z, '') else paid)]
                interesting = [q for q in interesting if general(q['loc']) not in opened and 'T:now' not in used(p, q['val'].z, '')
                               or 'T:now' in used(p, q['val'].z, '') and len([1 for t in timers.get(general(q['loc']), []) if t[0] is f]) < 2]
                if interesting:
                    if possible(p, w, lax=True) is not None:
                        coy = any('W:origin' in names(c) or any('code' in n and z3.is_false(z3.simplify(z3.substitute(c, (z3.BitVec(n, W), bv(1))))) for n in names(c)) for c in p.cons)
                        for q in interesting:
                            if 'T:now' not in used(p, q['val'].z, '') and (coy or _INIT.search(f.get('name') or '')):
                                continue                                     # only a person can join, or the list is set at the start
                            (timers if 'T:now' in used(p, q['val'].z, '') else opened).setdefault(general(q['loc']), []).append((f, x, p, q))
        for f, op, ev in locks:
            if general(ev['slot']) in timed and '[' in ev['slot']:
                add('INT_V14_LOCK', f, op['node'], fn=op['fn'].get('name'), **ev)
        for f, x in runs:
            for p in x.paths:
                if time.time() > end + LIMIT / 4:
                    break
                bans = any({'W:origin'} & names(c) or any('code' in n for n in names(c)) for c in p.cons)
                hs = [s for s in p.sends if var_of(s['target']) and var_of(s['target'])[:2] == 'S:' and hard(p, s)] if p.sends else []
                for s in hs:
                    t = var_of(s['target'])
                    if '[' not in t and getattr(p, 'w', None) is not None and not bans:
                        if any(q['loc'] == t and q['val'].z is not None and z3.simplify(q['val'].z).eq(SENDER) for q in p.writes):
                            if possible(p, p.w, lax=True) is not None:
                                add('DOS_V14_KING', f, s['node'], slot=t)
                gs = {}
                for s in hs:
                    if 'P:' in (re.findall(r'\[([^\[\]]*(?:\[[^\[\]]*\])*[^\[\]]*)\]', var_of(s['target'])) or [''])[-1]:
                        continue                                             # the caller says who is paid and can leave somebody out
                    gs.setdefault(general(var_of(s['target'])), set()).add(var_of(s['target']))
                for g, ts in gs.items():
                    if len(ts) > 1 and g in opened and not bans:                # an address without code cannot refuse
                        s = next(s for s in hs if general(var_of(s['target'])) == g)
                        add('DOS_V14_PAYLOOP', f, s['node'], slot=g, joined_in=sorted({o[0].get('name') or 'fallback' for o in opened[g]}), bans=bans)
                for c in p.req:
                    for a in split_atoms(c):
                        if a.decl().kind() == z3.Z3_OP_EQ and z3.is_bv(a.arg(0)) and a.arg(0).size() == W and easy(a) and not any(z3.is_bv_value(v) and not 0 < v.as_long() < 2 ** 128 for v in a.children()) and sum('S:ethbal(W:this)' in ''.join(used(p, v, '')) for v in a.children()) == 1 and any(n.startswith('S:ethbal(W:this') for n in names(a)) and not any(n[:2] in 'P:U:H:' for n in names(a)):
                            add('DOS_V14_BALANCE_EQ', f, f, atom=str(a), cons=str(c)[:200])
                if getattr(p, 'w', None) is None:
                    continue
                for c in p.req:
                    for a in split_atoms(c):
                        n = names(a)
                        if 'T:now' in n:
                            a = z3.substitute(a, *[(z3.BitVec(k, W), p.defs[k]) for k in n if k in p.defs])    # last[x] + 1 days
                            n = names(a)
                            for v in n:
                                if v[:2] == 'S:' and re.match(r'S:\w+\[W:sender\]', v) and general(v) in timers and easy(a) and not any('[' in o for o in n if o != v):
                                    for (f2, x2, p2, q) in timers[general(v)]:
                                        if (id(q), id(p2)) in tried or not easy(q['val'].z) or any('[' in o for o in used(p2, q['val'].z, '')):
                                            continue
                                        now, start = z3.BitVec('T:now', W), bv(1700000000)
                                        val = z3.substitute(z3.substitute(q['val'].z, *[(z3.BitVec(k, W), d) for k, d in p2.defs.items()]), (now, start))
                                        if not z3.is_false(z3.simplify(z3.substitute(a, (z3.BitVec(v, W), val), (now, start + SHORT)))):
                                            continue                         # over within the hour, or a duration that this file does not fix
                                        tried.add((id(q), id(p2)))
                                        if listed(x2, p2):                   # only for a purchase from the pair, a member, ...
                                            continue
                                        if any(z3.simplify(z3.substitute(c2, (z3.BitVec(q['loc'], W), bv(1)))).eq(z3.BoolVal(False)) for c2 in p2.cons):
                                            continue                         # set once
                                        k = re.match(r'S:\w+\[(P:\w+)\]', q['loc'])
                                        if k and x2.types.get(k[1], '').startswith('address'):
                                            free = [z3.BitVec(k[1], W) != SENDER, z3.BitVec('V:value', W) == 0]
                                            deal = {o for c2 in p2.cons + list(p2.defs.values()) for o in names(c2) if o[:2] == 'S:' and k[1] in o and 'W:sender' in o}
                                            free += [z3.Not(z3.Bool(o)) if x2.types.get(o) == 'bool' else z3.BitVec(o, W) == 0 for o in deal]    # no allowance from the victim
                                            if possible(p2, p2.w, free) is not None:
                                                add('DOS_V14_TIMER', f2, q['node'], slot=q['loc'], blocks=f.get('name'), cond=str(c)[:200])
    return out


def analyze(sources, compiler=None, remappings=(), timeout=60):
    """{file name: source} -> ({file name: [finding]}, 'ok X.Y.Z'), or (None, reason) when there are no types to decide on."""
    unit, why = F.load(sources, compiler, remappings, timeout)
    if unit is None:
        return None, why
    out = {n: [] for n in sources}
    for f in findings(unit, tuple(map(int, why.split()[1].split('.')))):
        out[f['fn_file']].append(f)
    return out, why


def detect(facts, ls, le, on=None):
    """Pids for the function that starts on a line ls..le, given `facts` of its file; None (nothing compiled) and the flag off give []."""
    if not (enabled() if on is None else on):
        return []
    return sorted({f['pid'] for f in facts or [] if ls <= f['fn_line'] <= le})
