"""ac_v17.py (2026-12-23) - recall for CallToUnknown and AccessControl: functions that a stranger can run and v14 to v16 miss.

Two parts, kept behind one flag of their own (RULES_V17, default 0). Pids are new, so v14 to v16 keep their measured meaning.

WIDER: the shapes of v14 to v16 again, with some abstentions less. Reported as ACC_V17_WIDE / CTU_V17_WIDE with the old pid as evidence.
  - a condition that lets everybody through except one address (`msg.sender != pair`), or everybody who is not on a list (`!banned[from]`,
    when the function itself does not write the list), is not a guard;
  - an equality that the caller meets with the right argument (`id == tokenId`) is not a guard;
  - OPEN_SEND no longer needs an owner variable, a ledger or a caller check elsewhere is enough;
  - the ledger is also found when balanceOf reads it through helpers or super.
NEW shapes:
  ACC_V17_ETH_BARE       anybody takes the ether of a contract without owner or ledger, which keeps ether that others pay in
  ACC_V17_KILL_BARE      anybody destroys such a contract, or one that stores something for others
  ACC_V17_CTOR_OWNER     a constructor under another name than its contract, or an init() that can run again: anybody makes themselves owner
  ACC_V17_STORED_LEDGER  anybody lowers or raises the balance of a stored address by an amount of their choice
  ACC_V17_HELPER         a function written as an internal helper (`_burn`, `_setOwner`) is public and moves what is not the caller's
  ACC_V17_RECEIVER       a token receiver hook credits its arguments and does not check that the caller is the token
  ACC_V17_PULL_UNPAID    transferFrom(victim, this, ..), victim chosen by the caller, tokens are used and the victim is not credited
  ACC_V17_SET_TARGET     anybody replaces the contract that a token without any caller check asks or calls
  ACC_V17_ENCODED_PULL   transferFrom(from, to, ..) put together with abi.encode, from and to chosen by the caller, in a public function
  ACC_V17_LOAN_STARTER   the shape CALLBACK_START of v15 without the Uniswap V3 callback, in a contract that keeps positions or approvals
  CTU_V17_DATA_CALL      the caller writes the whole calldata of a call from a token contract to a stored address
  CTU_V17_SPEND_CALL     the caller chooses target and calldata, and the ether of the contract pays for it

Under a switch of its own, RULES_V17_TRUST (default 0), and WITHOUT a class, because louis has not decided where it belongs:
  TRUST_V17_CALLER_CONTRACT  the function takes the word of a contract that the caller supplies and then credits or pays

Usage as in ctu_ac.py.
"""
import os
import re

import facts as F
import ctu_ac as T
import ac_more as M
import ac_v16 as N

PIDS = ('ACC_V17_WIDE', 'CTU_V17_WIDE', 'ACC_V17_ETH_BARE', 'ACC_V17_KILL_BARE', 'ACC_V17_CTOR_OWNER', 'ACC_V17_STORED_LEDGER', 'ACC_V17_HELPER',
        'ACC_V17_RECEIVER', 'ACC_V17_ENCODED_PULL', 'ACC_V17_PULL_UNPAID', 'ACC_V17_SET_TARGET', 'ACC_V17_LOAN_STARTER', 'CTU_V17_DATA_CALL', 'CTU_V17_SPEND_CALL')
# silent in detect() after round 12, by the line set before it: 10 of 15 and 7 of 9 alerts confirmed. findings() still reports them.
WEAK = {'ACC_V17_LOAN_STARTER', 'ACC_V17_ETH_BARE'}
CLASS = {p: 'CallToUnknown' if p.startswith('CTU') else 'AccessControl' for p in PIDS}
TRUST = 'TRUST_V17_CALLER_CONTRACT'                                          # no entry in CLASS on purpose
_BACK = re.compile('refund|sweep|unwrap|claim|skim|rescue_?dust', re.I)      # hands back what the same transaction left in a router
_HOOK = re.compile(r'^(onERC(721|1155)(Batch)?Received|tokensReceived|onTokenTransfer|tokenFallback|onTransferReceived)$')
_OWNER = re.compile(r'owner|admin|ceo|founder|creator|beneficiary|wallet|gov', re.I)


def enabled():
    return os.environ.get('RULES_V17', '0') == '1'


def trust_enabled():
    return os.environ.get('RULES_V17_TRUST', '0') == '1'


# ---- a wider walk --------------------------------------------------------------------------------------------------------------------
def required(sides):
    """{id(atom): value it must have} for the parts of the conditions whose value is known; parts needed both ways are left out."""
    out, both = {}, set()

    def put(e, value):
        e = F.strip_tuple(e)
        if e.get('nodeType') == 'UnaryOperation' and e.get('operator') == '!':
            return put(e['subExpression'], not value)
        if e.get('nodeType') == 'BinaryOperation' and e['operator'] in ('&&', '||'):
            if value == (e['operator'] == '&&'):
                put(e['leftExpression'], value); put(e['rightExpression'], value)
            return None
        if out.setdefault(id(e), value) != value:
            both.add(id(e))

    for cond, value in sides:
        if value is not None:
            put(cond, value)
    return {k: v for k, v in out.items() if k not in both}


def excludes_few(leaf, w, atom, value):
    """Does everybody pass, except one stored address or the addresses on a list?"""
    e = atom[0]
    if e.get('nodeType') == 'BinaryOperation' and e['operator'] in ('==', '!='):
        lit = F.unwrap(e['rightExpression']) or {}
        if lit.get('nodeType') == 'Literal' and lit.get('kind') == 'bool':
            return excludes_few(leaf, w, (F.strip_tuple(e['leftExpression']),), value == ((lit['value'] == 'true') == (e['operator'] == '==')))
        sides = (atom[2], atom[3]) if len(atom) > 3 else ()
        return value == (e['operator'] == '!=') and sides in (({'sender'}, {'state'}), ({'state'}, {'sender'})) and \
            re.match('t_(address|contract)', F.tid(e['leftExpression'])) is not None
    if e.get('nodeType') == 'IndexAccess' and value is False:
        ref = (F.unwrap(e['baseExpression']) or {}).get('referencedDeclaration')
        return ref in leaf.state and F.tstr(leaf.state[ref]) == 'mapping(address => bool)' and ref not in w.writes
    return False


def caller_picks(atom, value):
    """Can the caller meet the condition with the right argument: `id == tokenId`, `kind == Kind.Sell`, an unused `slot[id] == 0`?"""
    e = atom[0]
    if e.get('nodeType') != 'BinaryOperation' or e['operator'] not in ('==', '!='):
        return False
    sides = [F.unwrap(e['leftExpression']) or {}, F.unwrap(e['rightExpression']) or {}]
    if value == (e['operator'] == '!=') and (T.is_zero(sides[0]) or T.is_zero(sides[1])) and 'ext' in atom[1] and atom[1] <= {'ext', 'param', 'state', 'arg:param', 'arg:state', 'asks', 'token'} \
            and re.match('t_(address|contract)', F.tid(sides[T.is_zero(sides[0])])):
        return True                                                         # `factory.getPair(a, b) != 0`: any existing pair will do
    if not all(re.match('t_(u?int|enum|rational|bytes32)', F.tid(x)) for x in sides):
        return False
    if sides[0].get('nodeType') == 'BinaryOperation' and sides[0]['operator'] == '/' and value and _small(sides[1]) and all(_small(F.unwrap(sides[0][k]) or {}) for k in ('leftExpression', 'rightExpression')):
        return True                                                         # `c / a == b`, the check of a multiplication
    if value and e['operator'] == '==' and sides[0].get('nodeType') == 'IndexAccess' and T.is_zero(sides[1]) and atom[2] == {'state', 'param'}:
        return True
    return any(a == {'param'} and x.get('nodeType') == 'Identifier' and b <= {'state'} for a, b, x in ((atom[2], atom[3], sides[0]), (atom[3], atom[2], sides[1])))


def _small(e):
    """A local number with a name such as a, b, c, as in SafeMath."""
    return e.get('nodeType') == 'Identifier' and len(e.get('name') or '') <= 2


class _Wide:
    """Leaves out the conditions that exclude only a few, or that the caller meets by choosing an argument."""

    def __init__(self, leaf, entry):
        super().__init__(leaf, entry)
        dropped, kept = set(), set()
        # `if (list[i] == who) return true;` in a helper only shapes its answer, so only checks that revert and the entry's own conditions count
        clear = {id(n) for c, _ in self.checks for n in F._walk(c)} | {id(n) for n in F._walk(entry.get('body') or {})}
        for s in self.sinks:
            need = required(s['sides'])
            few = {id(a[0]) for a in s['conds'] if id(a[0]) in clear and (caller_picks(a, need.get(id(a[0]))) or id(a[0]) in need and excludes_few(leaf, self, a, need[id(a[0])]))}
            kept |= {id(a[0]) for a in s['conds'] if id(a[0]) not in few}
            for a in s['conds']:
                if id(a[0]) in few:
                    dropped |= {id(n) for n in F._walk(a[0])}
            s['conds'] = [a for a in s['conds'] if id(a[0]) not in few]
        self.sender_uses = [u for u in self.sender_uses if id(u[1]) not in dropped or id(u[1]) in kept]


class Walk(_Wide, N.Walk):
    """Also records transferFrom calls that are put together with abi.encode..."""

    def call(self, e):
        c = F.callee(e)[0]
        args = e.get('arguments') or []
        if c.get('nodeType') == 'MemberAccess' and c.get('memberName') in ('encodeWithSelector', 'encodeWithSignature') and len(args) == 4 and self.pulls(args[0]):
            vals = [self.ev(a) for a in args[1:]]
            self.sink('ENCODED_PULL', e, frm=vals[0], to=vals[1], amount=vals[2])
        return super().call(e)

    def pulls(self, e):
        e = F.unwrap(e) or {}
        v = self.leaf.state.get(e.get('referencedDeclaration')) if e.get('nodeType') == 'Identifier' else None
        text = self.u.text(v['value'] if v is not None and v.get('constant') and v.get('value') else e)
        return re.search(r'\btransferFrom\(address,\s*address,\s*uint256\)|0x23b872dd|\.transferFrom\.selector', text) is not None


class MoreWalk(_Wide, M.Walk):
    pass


def ledgers(leaf, depth=3):
    """As ctu_ac.ledgers, but balanceOf may read the mapping through helpers of its own or through super."""
    out = T.ledgers(leaf)
    if out:
        return out

    def read(f, left):
        for n in F._walk(f.get('body') or {}):
            if n['nodeType'] == 'Identifier' and n.get('referencedDeclaration') in leaf.state:
                out.add(n['referencedDeclaration'])
            elif left and n['nodeType'] == 'FunctionCall' and n.get('arguments'):
                c = F.callee(n)[0]
                g = leaf.resolve(c.get('referencedDeclaration'), c.get('nodeType') == 'MemberAccess')
                if g is not None and g['id'] != f['id']:
                    read(g, left - 1)

    for (name, types), f in leaf.fns.items():
        if name == 'balanceOf' and len(types) == 1:
            read(f, depth)
    return {i for i in out if re.match(r'mapping\(address => uint\d*\)', F.tstr(leaf.state[i]))}


# ---- new shapes ----------------------------------------------------------------------------------------------------------------------
def _keeps_ether(leaf):
    """Does an open payable function only take the ether, without a word to another contract?"""
    for f in leaf.fns.values():
        if (f.get('stateMutability') == 'payable' or f.get('payable')) and not F.is_constructor(f) and f.get('visibility') in ('public', 'external'):
            calls = [n for n in F._walk(f['body']) if n['nodeType'] == 'FunctionCall' and n.get('kind') == 'functionCall' and F.callee(n)[0].get('nodeType') == 'MemberAccess']
            asks = any(n['nodeType'] == 'BinaryOperation' and n['operator'] in ('==', '!=') and 'msg.sender' in leaf.u.text(n) for n in F._walk(f['body']))
            if not asks and not f.get('modifiers') and not [n for n in calls if re.search('external|barecall|_send|_transfer', F.tid(F.callee(n)[0]))]:
                return True
    return False


def _unset(leaf, atom, value):
    """Is this a stored flag that has the needed value as long as nobody sets it?"""
    e = F.unwrap(atom[0]) or {}
    v = leaf.state.get(e.get('referencedDeclaration')) if e.get('nodeType') == 'Identifier' else None
    if v is None or F.tstr(v) != 'bool' or value is None:
        return False
    first = F.unwrap(v.get('value')) or {}
    return value == (first.get('value') == 'true')


def _overflow(atom):
    """`c >= a` on two local numbers: the check of an addition or subtraction, not of the caller."""
    e = atom[0]
    sides = [F.unwrap(e.get(k)) or {} for k in ('leftExpression', 'rightExpression')]
    return e.get('operator') in ('>=', '<=', '>', '<') and atom[1] <= {'state'} and all(x.get('nodeType') == 'Identifier' and T.numeric(x) for x in sides) \
        and all(len(x.get('name') or '') <= 2 for x in sides)


def _ctor_like(unit, w, con):
    return N._old(unit, w, con) or re.match('const', w.entry.get('name') or '', re.I) is not None


def _used_elsewhere(leaf, var, entry):
    """Is the variable read in another function than a plain getter?"""
    return M._used(leaf, var, entry) or any(n.get('referencedDeclaration') == var for m in leaf.mods.values() for n in F._walk(m.get('body') or {}))


def _new(unit):
    out = []
    for con in unit.leaves:
        if T._TEST.search(con['name']):
            continue
        leaf, walks = F.Leaf(unit, con), []
        for f in leaf.entries:
            try:
                walks.append(Walk(leaf, f))
            except (F.TooBig, RecursionError):
                continue
        auth, books = T.auth_vars(leaf, walks), ledgers(leaf)
        named_ctor = any(F.is_constructor(f) and unit.owner.get(f['id'], {}).get('id') == con['id'] for f in unit.functions.values())
        nft = ('ownerOf', ('uint256',)) in leaf.fns
        keeps = _keeps_ether(leaf)
        checked = any({'sender', 'state'} <= a[1] and T.judge(leaf, a) == 'guard' for w in walks for s in w.sinks for a in s['conds'])

        def add(pid, w, s, **ev):
            name, line = unit.where(s['node'])
            fname, fline = unit.where(w.entry)
            out.append(dict(pid=pid, file=name, line=line, contract=con['name'], function=w.entry.get('name') or 'fallback',
                            fn_file=fname, fn_line=fline, fn_id=w.entry['id'], sink_fn=s['fn'].get('name'), evidence=ev))

        _pulls(unit, leaf, add)
        if any(f.get('name') in M._LOAN for f in leaf.entries) and _keeps_value(leaf, auth):
            for f in leaf.entries:
                if f.get('name') in M._LOAN and 'V3Flash' not in f['name']:
                    try:
                        w = M.Walk(leaf, f)
                    except (F.TooBig, RecursionError):
                        continue
                    M._callback(leaf, w, lambda pid, w, s, **ev: add('ACC_V17_LOAN_STARTER', w, s, **ev) if pid == 'ACC_V15_CALLBACK_START' else None)
        for w in walks:
            name, sinks = w.entry.get('name') or '', w.sinks
            if not name or w.always_reverts or T._TEST_FN.search(name) or re.search('faucet', name, re.I):
                continue
            valued = w.entry.get('stateMutability') == 'payable' or w.entry.get('payable') or any('value' in a[1] for s in sinks for a in s['conds'])
            timed = any('block' in a[1] and not re.search('balance', unit.text(a[0])) for s in sinks for a in s['conds'])
            calls = [s for s in sinks if s['kind'] in ('EXTERNAL', 'TRANSFER_FROM', 'SELFDESTRUCT') or s['kind'] == 'LOW' and s['low'].startswith('bare')]
            asks = N._asks_sender(leaf, w)
            setup = re.match('_*(init|initialize|setup)$', name, re.I) is not None
            quiet = not (valued or w.sender_uses or w.ext_calls or asks)
            moves = [(T.direction(s['node']), s) for s in sinks if s['kind'] == 'WRITE' and s['keys'] and s['var'] in books]
            for s in sinks:
                k, open_ = s['kind'], N._open(leaf, w, s)
                if k == 'LOW' and open_ and quiet and not (auth or books) and keeps and not _BACK.search(name) and s['target'] in ({'param'}, {'sender'}) and s['low'] in ('send', 'transfer', 'barecall') \
                        and s.get('ether') and s['ether'] <= {'param', 'block'} and not (s['low'] == 'barecall' and s['args'] and s['args'][0]) and not [x for x in calls if x['kind'] != 'LOW']:
                    add('ACC_V17_ETH_BARE', w, s, to=sorted(s['target']))
                if k == 'SELFDESTRUCT' and open_ and quiet and not (auth or books) and not timed and s['args'] and s['args'][0] in ({'param'}, {'sender'}) \
                        and (keeps or any(x['kind'] == 'WRITE' for o in walks if o is not w for x in o.sinks)):
                    add('ACC_V17_KILL_BARE', w, s, to=sorted(s['args'][0]))
                if k == 'LOW' and s['low'] == 'barecall' and open_ and quiet and keeps and s['target'] == {'param'} and s.get('ether') and s['ether'] <= {'param', 'block'} \
                        and s['args'] and s['args'][0] == {'param'} and not (books or any(x['kind'] == 'TRANSFER_FROM' for o in walks for x in o.sinks)):
                    add('CTU_V17_SPEND_CALL', w, s, ether=sorted(s['ether']))
                if k == 'LOW' and s['low'] == 'barecall' and open_ and quiet and books and s['target'] == {'state'} and s['args'] and s['args'][0] == {'param'}:
                    add('CTU_V17_DATA_CALL', w, s)
                if k == 'ENCODED_PULL' and quiet and s['frm'] == s['to'] == {'param'} and T.path(leaf, w, s) <= {'open', 'lock'} and not any(n == 'transferFrom' for n, _ in leaf.fns):
                    add('ACC_V17_ENCODED_PULL', w, s)
                if k != 'WRITE':
                    continue
                if (setup or not named_ctor and _ctor_like(unit, w, con)) and not s['path'] and s['op'] == '=' and s['tags'] == {'sender'} and s['var'] in leaf.state and F.tid(leaf.state[s['var']]).startswith('t_address') \
                        and (s['var'] in auth or _OWNER.search(leaf.state[s['var']]['name'])) and not (valued or calls or w.ext_calls) and not asks \
                        and (_used_elsewhere(leaf, s['var'], w.entry) or any(x['keys'] for x in sinks if x['kind'] == 'WRITE')):
                    need = required(s['sides'])
                    rest = [a for a in s['conds'] if not (N._harmless(a) and not T.run_once(leaf, w, a[0])) and not _overflow(a) and not _unset(leaf, a, need.get(id(a[0])))]
                    if T.path(leaf, w, dict(s, conds=rest)) <= {'open', 'lock'} and not any(_unset(leaf, a, need.get(id(a[0]))) and T.run_once(leaf, w, a[0]) for a in s['conds']):
                        add('ACC_V17_CTOR_OWNER', w, s, var=leaf.state[s['var']]['name'])
                if s['var'] in books and s['keys'] == [{'state'}] and s['amount'] == {'param'} and open_ and quiet and not calls and not nft and len(moves) == 1 and T.direction(s['node']):
                    add('ACC_V17_STORED_LEDGER', w, s, way=T.direction(s['node']))
            if (books or any(n == 'transferFrom' for n, _ in leaf.fns)) and quiet and M._is_setter(leaf, w) and M._SETTER.match(name) and not checked and all(N._open(leaf, w, s) for s in sinks):
                asked = {n.get('referencedDeclaration') for f in leaf.fns.values() if f['id'] != w.entry['id'] for c in F._walk(f['body'])
                         if c['nodeType'] == 'MemberAccess' and '_external_' in F.tid(c) for n in F._walk(c['expression'])}
                hit = [s for s in sinks if s['var'] in asked and re.match('t_(contract|address)', F.tid(s['lhs']))]
                if hit:
                    add('ACC_V17_SET_TARGET', w, hit[0], var=leaf.state[hit[0]['var']]['name'])
            if _HOOK.match(name) and not w.ext_calls and not valued:
                ups = [s for s in sinks if s['kind'] == 'WRITE' and s['keys'] and T.direction(s['node']) > 0 and s['keys'][0] == {'param'} and s['amount'] and 'param' in s['amount']]
                looks = any({'sender', 'origin'} & a[1] for s in sinks for a in s['conds']) or any('sender' in key for s in sinks for key in s.get('keys') or [])
                if ups and not looks and T.path(leaf, w, ups[0]) <= {'open', 'lock', 'state'}:
                    add('ACC_V17_RECEIVER', w, ups[0])
            if name.startswith('_') and not name.startswith('__') and not re.search('init', name, re.I) and not valued and not asks and not w.sender_uses:
                for s in sinks:
                    p = T.path(leaf, w, dict(s, conds=[a for a in s['conds'] if not N._harmless(a) and not M._public_answer(a)]))
                    if not p <= {'open', 'lock'}:
                        continue
                    k = s['kind']
                    if k == 'WRITE' and s['keys'] and 'param' in s['keys'][0] and 'sender' not in s['tags'] and (s['var'] in books or T.direction(s['node']) and s['amount'] == {'param'}) \
                            or k == 'WRITE' and not s['keys'] and s['tags'] == {'param'} and F.tid(s['lhs']).startswith('t_address') and (s['var'] in auth or _OWNER.search(s['lhs'].get('name') or '')) \
                            or k == 'WRITE' and not s['keys'] and T.direction(s['node']) and s['amount'] == {'param'} and books \
                            or k in ('EXTERNAL', 'LOW') and _moves_token(s) and 'sender' not in set().union(set(), *s['args']):
                        add('ACC_V17_HELPER', w, s, kind=k)
                        break
    return out


def _pulls(unit, leaf, add):
    """ac_more._pull without a known winner: the approval of the victim is spent and nothing in the function is for the victim."""
    for f in leaf.entries:
        if not any(n['nodeType'] == 'MemberAccess' and n.get('memberName') in ('transferFrom', 'safeTransferFrom') for g in leaf.fns.values() for n in F._walk(g['body'])):
            return
        try:
            w = MoreWalk(leaf, f)
        except (F.TooBig, RecursionError):
            continue
        for s in w.sinks:
            if s['kind'] != 'TRANSFER_FROM' or s['frm'] != {'param'} or s['to'] != {'self'} or s['amount'] - {'param', 'state'} or w.always_reverts or w.sender_uses:
                continue
            victim = M._who(s['raw']['frm'])
            later = [x for x in w.sinks if x is not s and x['kind'] in ('EXTERNAL', 'SEND', 'LOW', 'WRITE') and x['node'] is not s['node'] and x.get('name') not in M._READ | M._APPROVE | {'transferFrom', 'safeTransferFrom'}]
            if len(victim) != 1 or not any(x['kind'] in ('EXTERNAL', 'SEND') for x in later) or any('delegate' in x.get('low', '') for x in w.sinks):
                continue
            if not T.path(leaf, w, s) <= {'open', 'lock', 'state'} or any(t.endswith('sender') or t in ('sig', 'hash', 'origin') for a in s['raw_conds'] for t in a[1]):
                continue
            if any(re.search('permit', x.get('name') or '', re.I) for x in w.sinks) or any({'sender', 'origin'} & t for x in w.sinks if x['kind'] == 'EXTERNAL' for t in x['args']):
                continue
            if any(victim & t for x in w.sinks if x is not s and x['node'] is not s['node'] and x.get('name') not in M._READ
                   for k in ('to', 'args', 'keys', 'tags', 'target') for t in M._sets(x['raw'].get(k))):
                continue                                                    # something is noted, sent or bought for the victim
            add('ACC_V17_PULL_UNPAID', w, s)
            break


def _keeps_value(leaf, auth):
    """Positions of others, approvals or an owner's holdings: what a loan started by a stranger can be turned against."""
    pulls = 0
    takes = False
    for f in leaf.entries:
        names = [n.get('memberName') for n in F._walk(f['body']) if n['nodeType'] == 'MemberAccess']
        pulls += 'transferFrom' in names or 'safeTransferFrom' in names
        takes |= f.get('name') not in M._CALLBACK and ('transfer' in names or 'safeTransfer' in names)
    return any(F.tid(v).startswith('t_mapping') for v in leaf.state.values()) or pulls >= 2 or len(auth) >= 2 or bool(auth) and takes


def _soft(leaf, atom):
    """A condition that the caller can meet by choosing the arguments."""
    e, tags = atom[0], set(atom[1])
    if T.judge(leaf, atom) in ('open', 'lock', 'state'):
        return True
    if tags & {'sender', 'origin', 'arg:sender', 'arg:origin', 'sig', 'hash', 'unknown', 'asm', 'block'} or e.get('nodeType') != 'BinaryOperation':
        return False
    if T.numeric(e['leftExpression']) and T.numeric(e['rightExpression']):
        return bool(tags & {'param', 'arg:param'}) and not any(n['nodeType'] == 'IndexAccess' for n in F._walk(e))
    return e['operator'] == '!='


def trust_findings(unit):
    """The function calls a contract that the caller supplies, does not look it up in its own storage, and then credits or pays somebody."""
    out = []
    for con in unit.leaves:
        if T._TEST.search(con['name']):
            continue
        leaf = F.Leaf(unit, con)
        if not any(re.match('t_(mapping|contract)', F.tid(v)) and not v.get('constant') for v in leaf.state.values()):
            continue                                                        # it keeps nothing for others, e.g. code that a wallet delegates to
        for f in leaf.entries:
            try:
                w = MoreWalk(leaf, f)
            except (F.TooBig, RecursionError):
                continue
            hit = None if w.always_reverts else _trusts(leaf, w)
            if hit:
                name, line = unit.where(hit['node'])
                fname, fline = unit.where(f)
                out.append(dict(pid=TRUST, file=name, line=line, contract=con['name'], function=f.get('name') or 'fallback', fn_file=fname, fn_line=fline,
                                fn_id=f['id'], sink_fn=hit['fn'].get('name'), evidence={}))
    return out


def _trusts(leaf, w):
    names = {p.get('name'): 'p:%d' % i for i, p in enumerate(F.params_of(w.entry)) if re.match('t_(address|contract)', F.tid(p))}
    for i, x in enumerate(w.sinks):
        if x['kind'] != 'EXTERNAL' or x['target'] != {'param'} or x['name'] in F._TOKEN_CALLS or re.match('on[A-Z]|permit', x['name'] or '') or re.search(r' (view|pure)\b', F.tstr(F.callee(x['node'])[0])):
            continue
        who = M._who(x['raw']['target'])
        mine = {n for n, p in names.items() if p in who}
        if len(who) != 1 or not mine:
            continue
        if any(y['kind'] == 'TRANSFER_FROM' and y['frm'] == {'sender'} and y['to'] == {'self'} and not M._who(y['raw']['token']) & who and 'state' not in y['token'] for y in w.sinks):
            continue                                                        # a helper that works with what the caller hands over
        for s in w.sinks[i + 1:]:
            to_caller = {'sender', 'param'}
            if s['kind'] == 'WRITE':
                credit = s['var'] in leaf.state and s['keys'] and T.direction(s['node']) > 0 and any(to_caller & k for k in s['keys'])
            elif s['kind'] == 'SEND':
                credit = s['to'] & to_caller and s['token'] & {'state', 'ext'} and not M._who(s['raw']['token']) & who
            else:
                credit = s['kind'] == 'EXTERNAL' and re.match('mint', s['name'] or '', re.I) and 'state' in s['target']
            if not credit or any(who & set(a[1]) and 'state' in a[1] and a[0].get('operator') != '!=' for a in s['raw_conds']):
                continue
            others = [t for n, t in s['ext_before'] if n not in F._TOKEN_CALLS and n != x['name']
                      and not any(y['kind'] == 'EXTERNAL' and y['name'] == n and M._who(y['raw']['target']) & who for y in w.sinks)]
            if any(t & {'sender', 'origin'} for t in others):
                continue
            if all(_soft(leaf, a) or mine & {n.get('name') for n in F._walk(a[0]) if n['nodeType'] == 'Identifier'} for a in s['conds']):
                return s
    return None


def _moves_token(s):
    if s['kind'] == 'LOW':
        return s['low'] == 'barecall' and s['target'] == {'param'} and bool(s['args']) and {'param', 'selector'} <= s['args'][0]
    return s['kind'] == 'EXTERNAL' and s['name'] in ('transfer', 'safeTransfer') and len(s['args']) == 2 and s['args'][1] == {'param'} and s['target'] <= {'param', 'state'}


def _on_a_date(unit, f):
    """Is this a release or a burn that is open to everybody because a time has passed?"""
    leaf = F.Leaf(unit, next(c for c in unit.leaves if c['name'] == f['contract']))
    return any('block' in a[1] for s in Walk(leaf, unit.functions[f['fn_id']]).sinks for a in s['conds'])


def findings(unit):
    wide = [dict(f, pid=('CTU' if f['pid'].startswith('CTU') else 'ACC') + '_V17_WIDE', evidence=dict(f['evidence'], shape=f['pid']))
            for f in T.findings(unit, Walk, ledgers) + M.findings(unit, MoreWalk, ledgers, wide=True) + N.findings(unit, Walk, ledgers) if f['pid'] not in M.WEAK]
    found = [f for f in wide if not (f['evidence']['shape'] == 'ACC_V14_BURN_OTHERS' and _on_a_date(unit, f))] + _new(unit)
    if not found:
        return []
    old = {(f['contract'], f['fn_id']) for f in T.findings(unit) + M.findings(unit) + N.findings(unit) if f['pid'] not in M.WEAK}
    seen, uniq = set(), []
    for f in found:
        k = f['pid'], f['contract'], f['fn_id']
        if k not in seen and k[1:] not in old:                              # what v14 to v16 report already is theirs
            seen.add(k); uniq.append(f)
    return uniq


def analyze(sources, compiler=None, remappings=(), timeout=60):
    """As ctu_ac.analyze, for the shapes of this file, the one without a class included."""
    unit, why = F.load(sources, compiler, remappings, timeout)
    if unit is None:
        return None, why
    out = {n: [] for n in sources}
    for f in findings(unit) + trust_findings(unit):
        out[f['fn_file']].append(f)
    return out, why


def detect(facts, ls, le, on=None, trust=None):
    """As ctu_ac.detect, behind RULES_V17; the shape without a class only behind RULES_V17_TRUST."""
    on, trust = enabled() if on is None else on, trust_enabled() if trust is None else trust
    return sorted({f['pid'] for f in facts or [] if ls <= f['fn_line'] <= le and f['pid'] not in WEAK and (trust if f['pid'] == TRUST else on)})
