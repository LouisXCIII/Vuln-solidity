"""ac_v16.py (2026-12-23) - AccessControl shapes for functions that a stranger could run in the EVM while v14 and v15 were silent.

The cases come from the signature research (241 functions, development data). Same facts and same rule as ctu_ac.py: a condition that is not
understood is a guard, and the function gets no alert. Kept apart so that each shape can be measured and dropped alone.

  ACC_V16_ETH_OUT       anybody sends the ether of the contract to themselves or to an address of their choice
  ACC_V16_KILL          anybody destroys a token contract that has no owner at all (v14 needs an owner to alert)
  ACC_V16_SELF_MINT     anybody credits themselves with an amount of their choice, without payment
  ACC_V16_OWNER_FUNDS   anybody moves the balance of a stored address (the owner) to themselves or to an address of their choice
  ACC_V16_SET_BALANCE   anybody overwrites the balance of an address of their choice
  ACC_V16_ROLE_MAP      anybody writes a mapping(address => bool) that decides elsewhere whether msg.sender may act
  ACC_V16_OWNER_CLEAR   anybody sets the owner to a fixed value (an open renounceOwnership)
  ACC_V16_OLD_CTOR      a constructor of Solidity < 0.5 under another name than its contract: anybody resets the first balance to themselves

Flag RULES_V16_AC (default 0). Usage as in ctu_ac.py.
"""
import os
import re

import facts as F
import ctu_ac as T

PIDS = ('ACC_V16_ETH_OUT', 'ACC_V16_KILL', 'ACC_V16_SELF_MINT', 'ACC_V16_OWNER_FUNDS', 'ACC_V16_SET_BALANCE', 'ACC_V16_ROLE_MAP', 'ACC_V16_OWNER_CLEAR', 'ACC_V16_OLD_CTOR')
CLASS = {p: 'AccessControl' for p in PIDS}


def enabled():
    return os.environ.get('RULES_V16_AC', '0') == '1'


class Walk(F.Walk):
    """The walk of facts.py that also records how much ether a low-level call sends."""

    def sink(self, kind, node, **kw):
        if kind == 'LOW':
            v = (kw.get('opts') or {}).get('value')
            kw['ether'] = set(kw['args'][0]) if kw['low'] in ('send', 'transfer') and kw['args'] else set().union(*[a[1] for a in self.atom_list(v)]) if v else None
        super().sink(kind, node, **kw)


def _roles(leaf, walks):
    """{id: [functions]} of the mappings whose entry for msg.sender lets a caller through."""
    out = {}
    for w in walks:
        for s in w.sinks:
            for e, tags, _, _ in s['conds']:
                x = F.unwrap(e) or {}
                if x.get('nodeType') == 'BinaryOperation' and x['operator'] in ('==', '!='):
                    sides = [F.unwrap(x['leftExpression']) or {}, F.unwrap(x['rightExpression']) or {}]
                    x = next((a for a, b in (sides, sides[::-1]) if b.get('nodeType') == 'Literal'), {})
                if x.get('nodeType') != 'IndexAccess' or not {'sender', 'state'} <= tags:
                    continue
                base, key = F.unwrap(x['baseExpression']) or {}, F.unwrap(x.get('indexExpression')) or {}
                ref = base.get('referencedDeclaration')
                own = key.get('memberName') == 'sender' or key.get('nodeType') == 'FunctionCall' or key.get('nodeType') == 'Identifier'
                if base.get('nodeType') == 'Identifier' and own and ref in leaf.state and F.tstr(leaf.state[ref]) == 'mapping(address => bool)':
                    out.setdefault(ref, set()).add(w.entry.get('name') or '')
    return out


def _positive(w, ref):
    """Is the role needed (`require(role[msg.sender])`), and not a black list or a note that the caller was here?"""
    for cond, goes_on in w.checks:
        e, sign = F.strip_tuple(cond), goes_on
        while e.get('nodeType') == 'UnaryOperation' and e.get('operator') == '!':
            e, sign = F.strip_tuple(e['subExpression']), not sign
        if e.get('nodeType') == 'BinaryOperation' and e['operator'] in ('==', '!='):
            lit = F.unwrap(e['rightExpression']) or {}
            if lit.get('nodeType') == 'Literal' and lit.get('kind') == 'bool':
                sign = sign == ((lit.get('value') == 'true') == (e['operator'] == '=='))
                e = F.strip_tuple(e['leftExpression'])
        if sign and e.get('nodeType') == 'IndexAccess' and (F.unwrap(e['baseExpression']) or {}).get('referencedDeclaration') == ref:
            return True
    return False


def findings(unit, walk=Walk, books_of=T.ledgers):
    out = []
    for con in unit.leaves:
        if T._TEST.search(con['name']):
            continue
        leaf, walks = F.Leaf(unit, con), []
        for f in leaf.entries:
            try:
                walks.append(walk(leaf, f))
            except (F.TooBig, RecursionError):
                continue
        auth, books, roles = T.auth_vars(leaf, walks), books_of(leaf), _roles(leaf, walks)
        roles = {r for r in roles if any(_positive(w, r) for w in walks)}
        nft = ('ownerOf', ('uint256',)) in leaf.fns
        funded = any(f.get('stateMutability') == 'payable' or f.get('payable') for f in leaf.fns.values())
        named_ctor = any(F.is_constructor(f) for f in leaf.fns.values())

        def add(pid, w, s, **ev):
            name, line = unit.where(s['node'])
            fname, fline = unit.where(w.entry)
            out.append(dict(pid=pid, file=name, line=line, contract=con['name'], function=w.entry.get('name') or 'fallback',
                            fn_file=fname, fn_line=fline, fn_id=w.entry['id'], sink_fn=s['fn'].get('name'), evidence=ev))

        for w in walks:
            name, sinks = w.entry.get('name') or '', w.sinks
            if not name or w.always_reverts or T._TEST_FN.search(name) or re.search('faucet', name, re.I):
                continue
            payable = w.entry.get('stateMutability') == 'payable' or w.entry.get('payable')
            valued = payable or any('value' in a[1] for s in sinks for a in s['conds'])
            calls = [s for s in sinks if s['kind'] in ('EXTERNAL', 'TRANSFER_FROM', 'SELFDESTRUCT') or s['kind'] == 'LOW' and s['low'].startswith('bare')]
            moves = [(T.direction(s['node']), s) for s in sinks if s['kind'] == 'WRITE' and s['keys']]
            ledger = [(d, s) for d, s in moves if s['var'] in books]
            ups, downs = [s for d, s in ledger if d > 0], [s for d, s in ledger if d < 0]
            open_ = {id(s): _open(leaf, w, s) for s in sinks}

            for s in sinks:
                k = s['kind']
                if not open_[id(s)]:
                    continue
                if k == 'LOW' and s['target'] in ({'param'}, {'sender'}, {'origin'}) and s.get('ether') and s['ether'] <= {'param', 'block'} and funded and (auth or books) and not valued \
                        and not w.sender_uses and not w.ext_calls and not [x for x in calls if x['kind'] != 'LOW'] and not any(d < 0 for d, _ in moves) \
                        and s['low'] in ('send', 'transfer', 'barecall') and not (s['args'] and s['low'] == 'barecall' and s['args'][0]):
                    add('ACC_V16_ETH_OUT', w, s, to=sorted(s['target']), ether=sorted(s['ether']))
                if k == 'SELFDESTRUCT' and books and not auth and not payable and not w.sender_uses and not w.ext_calls and not any('block' in a[1] for a in s['conds']) \
                        and s['args'] and s['args'][0] in ({'param'}, {'sender'}):
                    add('ACC_V16_KILL', w, s, to=sorted(s['args'][0]))
                if k != 'WRITE':
                    continue
                if s in ups and s['keys'][0] == {'sender'} and s['amount'] == {'param'} and not (downs or valued or calls or nft or w.ext_calls) \
                        and not any(d < 0 for d, _ in moves) and not any(x['kind'] == 'WRITE' and T.direction(x['node']) < 0 for x in sinks) \
                        and all(x['kind'] == 'WRITE' and x['keys'] == [{'sender'}] and T.direction(x['node']) > 0 or not x.get('keys') for x in sinks if x['kind'] == 'WRITE') \
                        and not _asks_sender(leaf, w) and _only_credits(unit, w, books):
                    add('ACC_V16_SELF_MINT', w, s)
                if s in downs and s['keys'][0] == {'state'} and (s['amount'] == {'param'} or s['amount'] is None and 'param' in s['tags']) and not (valued or calls or nft or w.ext_calls) \
                        and any(u['keys'][0] in ({'param'}, {'sender'}) for u in ups) and all(d['keys'][0] == {'state'} for d in downs) and not _asks_sender(leaf, w):
                    add('ACC_V16_OWNER_FUNDS', w, s, credits=sorted(sorted(u['keys'][0]) for u in ups))
                if s['var'] in books and s['keys'] == [{'param'}] and s['op'] == '=' and T.direction(s['node']) == 0 and s['tags'] <= {'param'} \
                        and not (valued or calls or nft or w.ext_calls or w.sender_uses) and not _asks_sender(leaf, w) and len(ledger) == 1:
                    add('ACC_V16_SET_BALANCE', w, s, value=sorted(s['tags']))
                if s['var'] in roles and s['keys'] == [{'param'}] and s['tags'] <= {'param'} and not _is_false(s['node']) and not (valued or calls or w.ext_calls or w.sender_uses) \
                        and not _asks_sender(leaf, w):
                    add('ACC_V16_ROLE_MAP', w, s, var=leaf.state[s['var']]['name'], value=sorted(s['tags']))
                if s['var'] in auth and not s['path'] and not s['tags'] and s['op'] in ('=', 'delete') and not (valued or calls or w.ext_calls or w.sender_uses) \
                        and not _asks_sender(leaf, w) and re.search('owner|admin|gov|auth', leaf.state[s['var']]['name'], re.I) \
                        and not re.search('lock|pending|proposed|new|next', leaf.state[s['var']]['name'], re.I) \
                        and len([x for x in sinks if x['kind'] == 'WRITE' and x['var'] == s['var']]) == 1 and not any('block' in a[1] for a in s['conds']):
                    add('ACC_V16_OWNER_CLEAR', w, s, var=leaf.state[s['var']]['name'])
                if s['var'] in books and s['keys'] == [{'sender'}] and s['op'] == '=' and not s['tags'] & {'param', 'value', 'sender', 'ext', 'unknown'} and T.direction(s['node']) == 0 \
                        and not named_ctor and not (valued or calls or w.ext_calls) and _old(unit, w, con) and not _zero(s['node']):
                    add('ACC_V16_OLD_CTOR', w, s)
    seen, uniq = set(), []
    for f in out:
        k = f['pid'], f['contract'], f['fn_id']
        if k not in seen:
            seen.add(k); uniq.append(f)
    return uniq


def _harmless(atom):
    """`c = a + v; require(c >= a)`, an overflow check, and `owner != address(0)`."""
    e, _, left, right = atom
    if e.get('nodeType') != 'BinaryOperation':
        return False
    if e['operator'] == '!=' and (T.is_zero(e['leftExpression']) or T.is_zero(e['rightExpression'])) and atom[1] <= {'state'}:
        return F.tid(e['leftExpression']).startswith('t_address') or F.tid(e['rightExpression']).startswith('t_address')
    return e['operator'] in ('>=', '<=', '>', '<') and any({'param', 'sender', 'state'} <= big and small <= big for big, small in ((left, right), (right, left)))


def _open(leaf, w, s):
    return T.path(leaf, w, dict(s, conds=[a for a in s['conds'] if not _harmless(a)])) <= {'open', 'lock'}


def _asks_sender(leaf, w):
    return any({'sender', 'origin'} & a[1] and T.judge(leaf, a) != 'open' and not _harmless(a) for s in w.sinks for a in s['conds'])


def _only_credits(unit, w, books):
    """Every use of msg.sender as a key is a mapping that this function adds to."""
    added = {id(n) for s in w.sinks if s['kind'] == 'WRITE' and T.direction(s['node']) > 0 for n in F._walk(s['node'])}
    return all(kind == 'index' and (id(n) in added) for kind, n in w.sender_uses)


def _is_false(node):
    r = F.unwrap(node.get('rightHandSide')) or {}
    return node.get('operator') == 'delete' or r.get('nodeType') == 'Literal' and r.get('value') == 'false'


def _zero(node):
    return node.get('operator') == 'delete' or T.is_zero(node.get('rightHandSide'))


def _old(unit, w, con):
    """Written like a constructor: a capital first letter, the contract name in another spelling, or it names the token."""
    name = w.entry.get('name') or ''
    if re.search('(?i)mint|claim|get|buy|airdrop|faucet|free', name):
        return False
    names = {s['lhs'].get('name') for s in w.sinks if s['kind'] == 'WRITE'}
    return re.match('[A-Z]', name) is not None or name.lower() == con['name'].lower() or bool(names & {'name', 'symbol'})


def analyze(sources, compiler=None, remappings=(), timeout=60):
    """As ctu_ac.analyze, for the shapes of this file."""
    unit, why = F.load(sources, compiler, remappings, timeout)
    if unit is None:
        return None, why
    out = {n: [] for n in sources}
    for f in findings(unit):
        out[f['fn_file']].append(f)
    return out, why


def detect(facts, ls, le, on=None):
    """As ctu_ac.detect, behind RULES_V16_AC."""
    if not (enabled() if on is None else on):
        return []
    return sorted({f['pid'] for f in facts or [] if ls <= f['fn_line'] <= le})
