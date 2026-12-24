"""ctu_ac.py (2026-12-22) - rules v14: narrow CallToUnknown and AccessControl alerts decided on typed facts (facts.py).

Definitions: DEF['CallToUnknown'], DEF['AccessControl'] in human_gold_v1/build_kit.py. A shape alerts only when every condition
between the caller and the sink is one that anybody can satisfy; anything the walk does not understand is an abstention.

  CTU_V14_ARB_CALL          target and first four bytes of a low-level call come from the caller, in a token or in a contract that
                            pulls tokens with transferFrom (so the call can use balances or approvals that are not the caller's)
  CTU_V14_ARB_DELEGATECALL  delegatecall / callcode to an address that the caller gives
  ACC_V14_AUTH_WRITE        anybody can overwrite an address that msg.sender is compared with elsewhere; not run-once initializers and
                            not when the caller hands over a token of their own for it
  ACC_V14_SELFDESTRUCT      anybody can destroy a contract that has a caller check elsewhere; not when it depends on the time
  ACC_V14_SPEND_APPROVAL    transferFrom(from, to, ..) on another token, from chosen by the caller, to = caller or chosen by the caller;
                            not in contracts that are tokens or token wrappers themselves
  ACC_V14_BURN_OTHERS       the balance of an address that the caller chooses goes down, and nothing looks at who is calling
  ACC_V14_OPEN_MINT         a balance goes up by an amount that the caller chooses, nothing is paid and no balance or
                            entitlement goes down
  ACC_V14_TX_ORIGIN         tx.origin == stored address is accepted as authorization (SWC-115)
No finding (abstain): the source does not compile, solc < 0.4.12, libraries, abstract or inherited contracts, contracts called Test* /
Mock* / *Faucet*, first-caller-wins initializers, functions that always revert, arbitrary calls in contracts without tokens or approvals,
any condition answered by another contract about a value of the caller (a whitelist, a vote).

Flag RULES_V14_CTU_AC (default 0). Off: detect() returns [].
  facts, status = analyze({'a.sol': source})        # {'a.sol': [finding, ...]} or (None, reason) = abstain
"""
import os
import re

import facts as F

CLASS = {
    'CTU_V14_ARB_CALL': 'CallToUnknown', 'CTU_V14_ARB_DELEGATECALL': 'CallToUnknown',
    'ACC_V14_AUTH_WRITE': 'AccessControl', 'ACC_V14_SELFDESTRUCT': 'AccessControl', 'ACC_V14_SPEND_APPROVAL': 'AccessControl',
    'ACC_V14_BURN_OTHERS': 'AccessControl', 'ACC_V14_OPEN_MINT': 'AccessControl', 'ACC_V14_TX_ORIGIN': 'AccessControl',
}
_TEST = re.compile(r'^(?:test|mock)|(?:test|mock)s?$|faucet|testnet|echidna|tester$|testv?\d+$|harness$|^\$', re.I)
_TEST_FN = re.compile(r'(?:for|only)_?tests?$|^test_?[A-Z]', re.I)
_LOCK = re.compile(r'reentr|locked|_lock|lock_|^lock$|status|mutex|entered|guardcounter|paused|stopped|halted', re.I)
_PAUSE = re.compile(r'paused|stopped|halted', re.I)
_INIT = re.compile(r'^_*(is_?)?(re)?init(iali[sz]ed|iali[sz]ing|ed)?(version)?$', re.I)


def enabled():
    return os.environ.get('RULES_V14_CTU_AC', '0') == '1'


def state_var(leaf, e, depth=3):
    """The state variable that expression e reads directly, also through a getter such as owner()."""
    e = F.unwrap(e)
    if not e:
        return None
    if e.get('nodeType') == 'Identifier' and e.get('referencedDeclaration') in leaf.state:
        return leaf.state[e['referencedDeclaration']]
    if depth and e.get('nodeType') == 'FunctionCall' and not e.get('arguments'):
        f = leaf.resolve(F.callee(e)[0].get('referencedDeclaration'))
        body = ((f or {}).get('body') or {}).get('statements') or []
        if len(body) == 1 and body[0]['nodeType'] == 'Return' and body[0].get('expression'):
            return state_var(leaf, body[0]['expression'], depth - 1)
    return None


def numeric(n):
    return bool(re.match(r't_u?int|t_rational', F.tid(n)))


def is_zero(e):
    e = F.unwrap(e) or {}
    return e.get('nodeType') == 'Literal' and re.fullmatch(r'0x0*|0+', str(e.get('value') or 'x')) is not None


def judge(leaf, atom):
    """'open' (anybody passes), 'state' (depends only on stored state), 'balance' (needs a sender balance), else 'guard'."""
    e, tags, left, right = atom
    tags = set(tags)
    fixed = None if e.get('nodeType') == 'Literal' else constant(leaf, e)    # `if (bad) assert(false);` is a plain revert
    if fixed is not None:
        return 'open' if fixed else 'guard'                                 # `return false;` never lets anybody pass
    if 'code:self' in tags:
        return 'guard'                                                      # `address(this).code.length > 0` reverts: only while it is constructed
    if any(t.startswith('code:') for t in tags):
        return 'open' if not tags & {'state', 'ext', 'unknown', 'sig', 'hash', 'asm'} else 'guard'
    names = [n.get('name') or n.get('memberName') or '' for n in F._walk(e) if n['nodeType'] in ('Identifier', 'MemberAccess')]
    if 'asm' in tags and tags <= {'asm', 'state'} and any(_LOCK.search(n) for n in names):
        return 'lock'                                                       # OpenZeppelin 5 keeps the lock behind a storage pointer set in assembly
    if tags & {'sig', 'hash', 'asm', 'unknown', 'asks'}:
        return 'guard'
    if 'ext' in tags and not tags & {'sender', 'origin'}:
        if tags & {'arg:sender', 'arg:origin', 'arg:unknown'}:
            return 'balance' if 'token' in tags else 'guard'
        return 'open' if 'token' in tags or not {t.split(':')[-1] for t in tags} - {'ext', 'param', 'block', 'value'} else 'guard'
    if tags & {'sender', 'origin'}:
        if not tags - {'sender', 'origin'}:
            if e.get('nodeType') == 'BinaryOperation' and (left and right or is_zero(e['leftExpression']) or is_zero(e['rightExpression'])):
                return 'open'                                               # msg.sender != 0, msg.sender == tx.origin
            return 'guard'
        if e.get('operator') in ('<', '<=', '>', '>=') and numeric(e['leftExpression']) and numeric(e['rightExpression']):
            return 'balance'
        return 'guard'
    if 'state' in tags and 'param' in tags:
        if e.get('nodeType') == 'BinaryOperation' and numeric(e['leftExpression']) and numeric(e['rightExpression']) and e['operator'] not in ('==', '!='):
            return 'open'
        return 'guard'
    if 'state' in tags:
        return 'lock' if any(_LOCK.search(n.get('name') or '') for n in F._walk(e) if n['nodeType'] == 'Identifier') else 'state'
    return 'open'


def constant(leaf, e, depth=3):
    """True / False when e is a literal, or a call of an own function that only returns one; else None."""
    e = F.unwrap(e) or {}
    if e.get('nodeType') == 'Literal' and e.get('kind') == 'bool':
        return e.get('value') == 'true'
    if e.get('nodeType') == 'UnaryOperation' and e.get('operator') == '!':
        v = constant(leaf, e['subExpression'], depth)
        return None if v is None else not v
    if depth and e.get('nodeType') == 'FunctionCall' and F.callee(e)[0].get('nodeType') == 'Identifier':
        f = leaf.resolve(F.callee(e)[0].get('referencedDeclaration'))
        body = ((f or {}).get('body') or {}).get('statements') or []
        if f and f.get('body') and not body and not (f.get('modifiers') or []):
            return False                                                    # `function can() internal returns (bool) {}`
        if len(body) == 1 and body[0]['nodeType'] == 'Return' and body[0].get('expression') and not (f.get('modifiers') or []):
            return constant(leaf, body[0]['expression'], depth - 1)
    return None


def run_once(leaf, w, e):
    """Does the function itself change what this condition on stored state tests (`require(!done); done = true;`)?"""
    for n in F._walk(e):
        ref = n.get('referencedDeclaration')
        if n['nodeType'] == 'Identifier' and ref in w.writes and ref in leaf.state:
            if not numeric(leaf.state[ref]) or e.get('operator') in ('==', '!=') or _INIT.match(leaf.state[ref]['name']):
                return True
    return False


def shuts(leaf, w, e):
    """`require(status == 0); status = 1;`: named like a lock, but the function never opens it again, so it is an initializer."""
    refs = {n.get('referencedDeclaration') for n in F._walk(e) if n['nodeType'] == 'Identifier'} & set(leaf.state)
    writes = [s['var'] for s in w.sinks if s['kind'] == 'WRITE' and s['var'] in refs]
    return len(writes) == 1 and run_once(leaf, w, e)


def must_be_on(leaf, w, e):
    """`require(_swapStatus == IN_PROGRESS)` in a function that never sets it: open only while another function of the contract runs."""
    refs = {n.get('referencedDeclaration') for n in F._walk(e) if n['nodeType'] == 'Identifier'} & set(leaf.state)
    refs = {r for r in refs if not leaf.state[r].get('constant')}
    return bool(refs) and not refs & set(w.writes) and not any(_PAUSE.search(leaf.state[r]['name']) for r in refs)


def picks_selector(atom):
    """`bytes4(data[:4]) == IERC20Permit.permit.selector`: the caller does not choose the function that is called."""
    e = atom[0]
    return e.get('nodeType') == 'BinaryOperation' and e['operator'] in ('==', '!=') and 'param' in atom[1] and F.tid(e['leftExpression']) == F.tid(e['rightExpression']) == 't_bytes4'


def voted(atom):
    """`votes[candidate] > totalSupply / 2`: stored votes for the value that is written decide, not the caller."""
    e, tags = atom[0], atom[1]
    return e.get('nodeType') == 'BinaryOperation' and e['operator'] in ('<', '<=', '>', '>=') and {'state', 'param'} <= tags and \
        any(n['nodeType'] == 'IndexAccess' and F.tid(n['baseExpression']).startswith('t_mapping') for n in F._walk(e))


def path(leaf, w, s):
    """The set of verdicts on every condition that sink s depends on."""
    out = set()
    for a in s['conds']:
        v = judge(leaf, a)
        if v == 'lock' and must_be_on(leaf, w, a[0]):
            v = 'state'
        out.add('once' if v == 'state' and run_once(leaf, w, a[0]) or v == 'lock' and shuts(leaf, w, a[0]) else v)
    for name, tags in s['ext_before']:
        if name not in F._TOKEN_CALLS and tags & {'sender', 'origin', 'unknown'}:
            out.add('guard')                                                # another contract saw the caller and may have reverted
    return out


def origin_checks(leaf, w):
    """Checks that let the caller through because tx.origin equals a stored address, alone or as one of several accepted addresses."""
    def split(e, op):
        e = F.strip_tuple(e)
        if e.get('nodeType') == 'BinaryOperation' and e['operator'] == op:
            return split(e['leftExpression'], op) + split(e['rightExpression'], op)
        return [e]

    def who(e, op):
        if e.get('nodeType') != 'BinaryOperation' or e['operator'] != op:
            return None
        sides = [F.unwrap(e['leftExpression']), F.unwrap(e['rightExpression'])]
        for a, b in (sides, sides[::-1]):
            if state_var(leaf, b) is not None and not F.tid(state_var(leaf, b)).startswith('t_contract') and a.get('nodeType') == 'MemberAccess':
                m = a.get('memberName'), F.tid(a['expression'])
                if m in (('origin', 't_magic_transaction'), ('sender', 't_magic_message')):
                    return m[0]
        return None

    for e, positive in w.checks:
        for term in split(e, '&&' if positive else '||'):
            kinds = [who(x, '==' if positive else '!=') for x in split(term, '||' if positive else '&&')]
            if 'origin' in kinds and None not in kinds:
                yield term


def auth_vars(leaf, walks):
    """{id: [functions]} of address state variables that msg.sender (or tx.origin) is compared with on the way to an effect."""
    out = {}
    for w in walks:
        for s in w.sinks:
            for e, tags, left, right in s['conds']:
                if e.get('nodeType') != 'BinaryOperation' or e['operator'] not in ('==', '!='):
                    continue
                for a, b, bt in ((left, e['rightExpression'], right), (right, e['leftExpression'], left)):
                    if a in ({'sender'}, {'origin'}) and bt == {'state'}:
                        v = state_var(leaf, b)
                        if v is not None and not (s['kind'] == 'WRITE' and s['var'] == v['id']):
                            out.setdefault(v['id'], set()).add(w.entry.get('name'))
    return out


def ledgers(leaf):
    """Ids of the mappings that hold token balances: what balanceOf(address) reads, or a public mapping called balanceOf."""
    out = set()
    for (name, types), f in leaf.fns.items():
        if name == 'balanceOf' and len(types) == 1:
            for n in F._walk(f['body']):
                if n['nodeType'] == 'Identifier' and n.get('referencedDeclaration') in leaf.state:
                    out.add(n['referencedDeclaration'])
    for i, v in leaf.state.items():
        if v.get('name') == 'balanceOf':
            out.add(i)
    return {i for i in out if re.match(r'mapping\(address => uint\d*\)', F.tstr(leaf.state[i]))}


def direction(node):
    """+1 / -1 for a ledger write that adds or subtracts, else 0."""
    op = node.get('operator')
    if op in ('+=', '-='):
        return 1 if op == '+=' else -1
    if op != '=':
        return 0
    signs = set()
    for n in F._walk(node['rightHandSide']):
        if n['nodeType'] == 'BinaryOperation' and n['operator'] in '+-':
            signs.add(1 if n['operator'] == '+' else -1)
        if n['nodeType'] == 'FunctionCall':
            name = (F.callee(n)[0].get('memberName') or F.callee(n)[0].get('name') or '').lower()
            signs |= {1} if re.search('add', name) else {-1} if re.search('sub', name) else set()
    return signs.pop() if len(signs) == 1 else 0


def findings(unit, walk=F.Walk, books_of=ledgers):
    """-> list of findings with the evidence used, for one compiled file. ac_v17.py passes a wider walk and a wider search for the ledger."""
    out = []
    for con in unit.leaves:
        leaf = F.Leaf(unit, con)
        walks = []
        for f in leaf.entries:
            try:
                walks.append(walk(leaf, f))
            except (F.TooBig, RecursionError):
                continue
        if _TEST.search(con['name']):
            continue
        auth = auth_vars(leaf, walks)
        facade = any(name in ('transferFrom', 'safeTransferFrom') for name, _ in leaf.fns)
        delegating = {w.entry['id'] for w in walks for s in w.sinks if s['kind'] == 'LOW' and s['low'] in ('baredelegatecall', 'barecallcode')}
        nft = ('ownerOf', ('uint256',)) in leaf.fns
        books = books_of(leaf)
        pulls = sorted({w.entry.get('name') or '' for w in walks for s in w.sinks if s['kind'] == 'TRANSFER_FROM' and s['frm'] & {'sender', 'param'}})

        def add(pid, w, s, **ev):
            name, line = unit.where(s['node'])
            fname, fline = unit.where(w.entry)
            out.append(dict(pid=pid, file=name, line=line, contract=con['name'], function=w.entry.get('name') or w.entry.get('kind') or 'fallback',
                            fn_file=fname, fn_line=fline, fn_id=w.entry['id'], sink_fn=s['fn'].get('name'), evidence=ev))

        for w in walks:
            sender_index = bool(w.sender_uses)
            asks = any(s['kind'] == 'EXTERNAL' and s['name'] not in ('transferFrom', 'safeTransferFrom') and any(t & {'sender', 'origin'} for t in s['args']) for s in w.sinks)
            senderish = sender_index or asks or any({'sender', 'origin'} & set(a[1]) and judge(leaf, a) != 'open' for s in w.sinks for a in s['conds'])
            outside = any(s['kind'] in ('EXTERNAL', 'LOW', 'TRANSFER_FROM') for s in w.sinks)
            signed = any(s['kind'] == 'EXTERNAL' and re.search('permit', s['name'] or '', re.I) and any('hash' in t for t in s['args']) for s in w.sinks)   # the holder signed this order
            pays = any(s['kind'] == 'TRANSFER_FROM' and s['frm'] == {'sender'} for s in w.sinks)   # the role is bought with the caller's own token
            ledger_moves = [(direction(s['node']), s) for s in w.sinks if s['kind'] == 'WRITE' and s['var'] in books and s['keys']]
            spends = any(s['kind'] == 'WRITE' and s['var'] not in books and direction(s['node']) < 0 for s in w.sinks)
            if _TEST_FN.search(w.entry.get('name') or ''):
                continue
            for s in w.sinks:
                p = path(leaf, w, s)
                k = s['kind']
                if p & {'guard', 'once'} or w.always_reverts:
                    continue
                if k == 'LOW' and s['target'] == {'param'} and not ('state' in p and re.match('_*init', w.entry.get('name') or '', re.I)) and s['low'] in ('barecall', 'baredelegatecall', 'barecallcode'):
                    if s['low'] != 'barecall':
                        if {f['id'] for f in leaf.entries} - delegating:    # else there is nothing here but the delegatecall
                            add('CTU_V14_ARB_DELEGATECALL', w, s, path=sorted(p), data=[sorted(a) for a in s['args']])
                    elif (books or pulls) and not any(picks_selector(a) for a in s['conds']) and s['args'] and 'param' in s['args'][0] and not s['args'][0] & {'selector', 'state', 'ext', 'unknown', 'asm'}:
                        add('CTU_V14_ARB_CALL', w, s, path=sorted(p), data=[sorted(a) for a in s['args']], pulls=pulls, token=bool(books))
                elif k == 'SELFDESTRUCT' and auth and p <= {'open', 'lock'} and not any('block' in a[1] for a in s['conds']):
                    add('ACC_V14_SELFDESTRUCT', w, s, path=sorted(p), to=[sorted(a) for a in s['args']])
                elif k == 'TRANSFER_FROM' and s['frm'] == {'param'} and s['to'] and s['to'] <= {'param', 'sender'} and s['amount'] <= {'param'} \
                        and not senderish and not facade and not signed and len({re.sub(r'\s', '', unit.text(n)) for n in s['nodes'][1:3]}) == 2:
                    add('ACC_V14_SPEND_APPROVAL', w, s, path=sorted(p), token=sorted(s['token']), to=sorted(s['to']), amount=sorted(s['amount']))
                elif k == 'WRITE' and s['var'] in auth and not s['path'] and not re.search('lock', leaf.state[s['var']]['name'], re.I) and p <= {'open', 'lock'} and not any(voted(a) for a in s['conds']) and s['tags'] and s['tags'] <= {'param', 'sender', 'origin'} and not pays:
                    add('ACC_V14_AUTH_WRITE', w, s, path=sorted(p), var=leaf.state[s['var']]['name'], guards=sorted(x or '' for x in auth[s['var']]), value=sorted(s['tags']))
                elif k == 'WRITE' and s['var'] in books and s['keys'] and not senderish and not nft and not outside:
                    d = direction(s['node'])
                    if d < 0 and s['keys'][0] == {'param'}:
                        add('ACC_V14_BURN_OTHERS', w, s, path=sorted(p), ups=[sorted(x['keys'][0]) for y, x in ledger_moves if y > 0])
                    elif d > 0 and s['keys'][0] and s['keys'][0] <= {'param', 'sender'} and s['amount'] == {'param'} and not any(y < 0 for y, _ in ledger_moves) and not spends:
                        if not w.ext_calls and not any('value' in a[1] for x in w.sinks for a in x['conds']) and 'value' not in s['tags']:
                            add('ACC_V14_OPEN_MINT', w, s, path=sorted(p), tags=sorted(s['tags']))
            effects = [s for s in w.sinks if s['kind'] in ('WRITE', 'LOW', 'SELFDESTRUCT', 'EXTERNAL', 'TRANSFER_FROM')]
            for term in list(origin_checks(leaf, w))[:1]:
                other = [a for s in effects for a in s['conds'] if judge(leaf, a) == 'guard' and id(a[0]) not in {id(n) for n in F._walk(term)}]
                inside = {id(n) for n in F._walk(term)}
                free = [s for s in effects if s['kind'] == 'WRITE' and not any(inside & {id(n) for n in F._walk(a[0])} for a in s['conds'])]
                once = re.match('_*(init|setup)', w.entry.get('name') or '', re.I) and any(judge(leaf, a) == 'state' and run_once(leaf, w, a[0]) for s in effects for a in s['conds'])
                if effects and not other and not once and not sender_index and not free:  # free: the function also works for others
                    add('ACC_V14_TX_ORIGIN', w, dict(effects[0], node=term), cond=unit.text(term))
    return out


def analyze(sources, compiler=None, remappings=(), timeout=60):
    """{file name: source} -> ({file name: [finding]}, 'ok X.Y.Z'), or (None, reason) when there are no types to decide on."""
    unit, why = F.load(sources, compiler, remappings, timeout)
    if unit is None:
        return None, why
    out = {n: [] for n in sources}
    for f in findings(unit):
        out[f['fn_file']].append(f)
    return out, why


def detect(facts, ls, le, on=None):
    """Pids for the function that starts on a line ls..le, given `facts` of its file; None (nothing compiled) and the flag off give []."""
    if not (enabled() if on is None else on):
        return []
    return sorted({f['pid'] for f in facts or [] if ls <= f['fn_line'] <= le})
