"""ac_more.py (2026-12-22) - more AccessControl shapes, taken from real incidents before 2025 (PR 22, development part only).

Kept apart from ctu_ac.py, whose eight shapes are measured, so that a weak shape here can be dropped alone. Same facts, same rule: any
condition that is not understood is a guard, and the function gets no alert.

  ACC_V15_OPEN_APPROVE     anybody makes the contract approve a spender of their choice
  ACC_V15_PULL_FROM        transferFrom(victim, this, ..), victim chosen by the caller, and the caller or a third address gets the benefit
  ACC_V15_OPEN_SEND        anybody sends the contract's own tokens to an address and in an amount of their choice
  ACC_V15_CALLBACK_CALLER  a flash-loan or swap callback acts on its arguments and never looks at who calls it
  ACC_V15_CALLBACK_START   a flash-loan callback checks the lender, not who started the loan, and acts on the data of the starter
  ACC_V15_OPEN_SETTER      a setter without a caller check, next to setters of the same contract that have one
  ACC_V15_LONE_SETTER      the same, when the contract checks its caller elsewhere but not in another plain setter
  ACC_V15_OPEN_FIXED_MINT  anybody mints a fixed amount to themselves or to an address of their choice, without limit or payment
  ACC_V15_NFT_TAKE         anybody changes or clears the owner of an NFT

Flag RULES_V15_AC (default 0). Usage as in ctu_ac.py.
"""
import os
import re

import facts as F
import ctu_ac as T

PIDS = ('ACC_V15_OPEN_APPROVE', 'ACC_V15_PULL_FROM', 'ACC_V15_OPEN_SEND', 'ACC_V15_CALLBACK_CALLER', 'ACC_V15_CALLBACK_START',
        'ACC_V15_OPEN_SETTER', 'ACC_V15_LONE_SETTER', 'ACC_V15_OPEN_FIXED_MINT', 'ACC_V15_NFT_TAKE')
CLASS = {p: 'AccessControl' for p in PIDS}
# Reported by analyze(), never by detect(): 0 of 3 confirmed on sample 4 (free tokens by design); 19 of 39 over sample 4 and rounds 7, 8 (the
# harm depends on what the contract holds and on code that is not in the file)
WEAK = {'ACC_V15_OPEN_FIXED_MINT', 'ACC_V15_CALLBACK_START'}
_APPROVE = {'approve', 'safeApprove', 'forceApprove', 'safeIncreaseAllowance', 'increaseAllowance', 'safeApproveMax'}
_SEND = {'transfer', 'safeTransfer'}
_READ = {'balanceOf', 'allowance', 'decimals', 'totalSupply', 'ownerOf'}
# callback -> index of the argument that names who started it (None: the callback is not told)
_LOAN = {'executeOperation': 3, 'onFlashLoan': 0, 'receiveFlashLoan': None, 'uniswapV2Call': 0, 'pancakeCall': 0, 'sushiCall': 0,
         'callFunction': 0, 'uniswapV3FlashCallback': None, 'pancakeV3FlashCallback': None}
_CALLBACK = set(_LOAN) | {'uniswapV3SwapCallback', 'uniswapV3MintCallback', 'pancakeV3SwapCallback', 'algebraSwapCallback'}
_SETTER = re.compile(r'^_?(set|change|update|edit|modify)[A-Z_]')


def enabled():
    return os.environ.get('RULES_V15_AC', '0') == '1'


def _plain(tags):
    return {t for t in tags if 'p:' not in t}


def _who(tags):
    return {t for t in tags if t.startswith('p:')}


class Walk(F.Walk):
    """The walk of facts.py that also remembers WHICH parameter a value comes from, and records approvals and sends made by helpers."""

    def __init__(self, leaf, entry):
        self.marked, self.branches = False, set()
        super().__init__(leaf, entry)
        for s in self.sinks:
            s['raw'] = {k: v for k, v in s.items()}
            s['raw_conds'] = s['conds']
            s['conds'] = [(a[0], _plain(a[1]), _plain(a[2]), _plain(a[3])) for a in s['conds']]
            s['ext_before'] = [(n, _plain(t)) for n, t in s['ext_before']]
            for k in ('target', 'token', 'frm', 'to', 'amount', 'tags'):
                if isinstance(s.get(k), set):
                    s[k] = _plain(s[k])
            for k in ('args', 'keys'):
                if s.get(k) is not None:
                    s[k] = [_plain(x) for x in s[k]]

    def function(self, f, vals):
        if not self.marked:
            self.marked = True
            for i, p in enumerate(F.params_of(self.entry)):
                self.env[p['id']] = {'param', 'p:%d' % i}
        elif vals and len(vals) == 3 and f.get('name') in _APPROVE | _SEND and self.takes_token(f):
            self.sink('APPROVE' if f['name'] in _APPROVE else 'SEND', self.stack[-1], token=vals[0], to=vals[1], amount=vals[2])
            self.ext_calls.append((f['name'], set()))
            return set()
        return super().function(f, vals)

    def stmt(self, st, rest):
        if st and st['nodeType'] == 'IfStatement':
            nodes = self.nodes
            self.branches |= {t for a in self.atom_list(st['condition']) for t in a[1]}
            self.nodes = nodes
        super().stmt(st, rest)

    def takes_token(self, f):
        kinds = [F.tid(p) for p in F.params_of(f)]
        return bool(re.match('t_(contract|address)', kinds[0]) and kinds[1].startswith('t_address') and kinds[2].startswith('t_uint'))

    def sink(self, kind, node, **kw):
        if kind == 'EXTERNAL' and len(kw['args']) == 2 and kw['name'] in ('approve', 'increaseAllowance', 'transfer'):
            super().sink('SEND' if kw['name'] == 'transfer' else 'APPROVE', node, token=kw['target'], to=kw['args'][0], amount=kw['args'][1])
        super().sink(kind, node, **kw)


def _opened(leaf, w, s):
    return not w.always_reverts and T.path(leaf, w, s) <= {'open', 'lock'}


def _nft_books(leaf):
    out = set()
    for (name, types), f in leaf.fns.items():
        if name == 'ownerOf' and types == ('uint256',):
            out |= {n['referencedDeclaration'] for n in F._walk(f['body']) if n['nodeType'] == 'Identifier' and n.get('referencedDeclaration') in leaf.state}
    return {i for i in out if re.match(r'mapping\(uint256 => (address|uint\d*)\)', F.tstr(leaf.state[i]))}


def _public_answer(atom):
    """`ownerOf(id) == from`, `owner != 0`: a comparison with stored addresses that anybody can read and then satisfy."""
    e, tags, _, _ = atom
    return e.get('nodeType') == 'BinaryOperation' and e['operator'] in ('==', '!=') and _plain(tags) <= {'state', 'param'} \
        and re.match('t_(address|contract)', F.tid(e['leftExpression'])) is not None


def findings(unit, walk=Walk, books_of=T.ledgers, wide=False):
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
        auth, books, nfts = T.auth_vars(leaf, walks), books_of(leaf), _nft_books(leaf)
        checked = [w for w in walks if any({'sender', 'state'} <= a[1] and T.judge(leaf, a) == 'guard' for s in w.sinks for a in s['conds'])]
        holder = auth or wide and (checked or books)
        guarded = [w for w in checked if _is_setter(leaf, w)]

        def add(pid, w, s, **ev):
            name, line = unit.where(s['node'])
            fname, fline = unit.where(w.entry)
            out.append(dict(pid=pid, file=name, line=line, contract=con['name'], function=w.entry.get('name') or 'fallback',
                            fn_file=fname, fn_line=fline, fn_id=w.entry['id'], sink_fn=s['fn'].get('name'), evidence=ev))

        for w in walks:
            if T._TEST_FN.search(w.entry.get('name') or ''):
                continue
            name, sinks = w.entry.get('name') or '', w.sinks
            kinds = {s['kind'] for s in sinks}
            free_call = any(s['kind'] == 'LOW' and s['low'].startswith('bare') and ('param' in s['target'] or any('param' in a for a in s['args']))
                            or s['kind'] == 'EXTERNAL' and s['name'] not in _READ | _APPROVE | _SEND | {'transferFrom', 'safeTransferFrom'} and 'param' in s['target'] for s in sinks)
            pays = any(s['kind'] == 'TRANSFER_FROM' and 'sender' in s['frm'] for s in sinks) or any('value' in a[1] for s in sinks for a in s['conds'])
            downs = any(s['kind'] == 'WRITE' and s['keys'] and T.direction(s['node']) < 0 for s in sinks)
            callback = name in _CALLBACK
            free_call = free_call or any(n['nodeType'] == 'InlineAssembly' and re.search(r'\bcall\s*\(', unit.text(n)) for n in F._walk(w.entry.get('body') or {}))
            asks = any(s['kind'] == 'EXTERNAL' and s['name'] not in F._TOKEN_CALLS and any(x & {'sender', 'origin'} for x in s['args'] + [s['target']]) for s in sinks)
            if callback:
                _callback(leaf, w, add)
                continue
            for s in sinks:
                if s['kind'] == 'APPROVE' and s['to'] == {'param'} and not (free_call or pays or downs or asks or w.sender_uses) and _opened(leaf, w, s) and (auth or books) \
                        and not (name == 'approve' and any(n in ('transferFrom', 'ownerOf') for n, _ in leaf.fns)):     # a front for a token
                    add('ACC_V15_OPEN_APPROVE', w, s, token=sorted(s['token']), amount=sorted(s['amount']))
                if s['kind'] == 'SEND' and not name.lower().endswith('callback') and s['to'] in ({'param'}, {'sender'}) and s['amount'] == {'param'} and holder and not (free_call or pays or downs or asks or w.sender_uses) \
                        and 'TRANSFER_FROM' not in kinds and s['token'] <= {'state', 'param'} and _opened(leaf, w, s) \
                        and not any(x['kind'] == 'EXTERNAL' and x['name'] not in _READ | _APPROVE | _SEND for x in sinks):     # the tokens were just bought
                    add('ACC_V15_OPEN_SEND', w, s, token=sorted(s['token']), to=sorted(s['to']))
                if s['kind'] == 'EXTERNAL' and re.match('swapExact(?!ETH|AVAX|BNB|MATIC)', s['name'] or '') and s['args'] and s['args'][0] == {'param'} and holder and 'TRANSFER_FROM' not in kinds \
                        and any(t == {'param'} and F.tid(n).startswith('t_address') for t, n in zip(s['args'], s['node'].get('arguments') or [])) \
                        and s['target'] == {'state'} and not (free_call or pays or downs or asks or w.sender_uses) and _opened(leaf, w, s):
                    add('ACC_V15_OPEN_SEND', w, s, through=s['name'])
                if s['kind'] == 'TRANSFER_FROM' and s['frm'] == {'param'} and s['to'] == {'self'}:
                    _pull(leaf, w, s, add)
                if s['kind'] == 'WRITE' and s['var'] in books and s['keys'] and s['keys'][0] and s['keys'][0] <= {'param', 'sender'} and T.direction(s['node']) > 0 \
                        and s['amount'] == set() and not (pays or downs or asks or w.ext_calls or nfts) and T.path(leaf, w, s) <= {'open'} \
                        and not [x for x in w.sender_uses if x[1] is not s['lhs'] and x[0] == 'index' and unit.text(x[1]) != unit.text(s['lhs'])]:
                    add('ACC_V15_OPEN_FIXED_MINT', w, s, to=sorted(s['keys'][0]))
                if s['kind'] == 'WRITE' and s['var'] in nfts and s['keys'] and 'param' in s['keys'][0] and s['tags'] <= {'param'} and not (pays or asks or w.sender_uses):
                    rest = dict(s, conds=[a for a in s['conds'] if not _public_answer(a)])
                    if any(_public_answer(a) and T.is_zero(a[0]['rightExpression']) and a[0]['operator'] == '==' for a in s['conds']):
                        continue                                            # the token must not exist yet: a mint, judged elsewhere
                    if _opened(leaf, w, rest):
                        add('ACC_V15_NFT_TAKE', w, s, value=sorted(s['tags']))
            if checked and not pays and _is_setter(leaf, w) and _SETTER.match(name) and all(_opened(leaf, w, s) for s in sinks) and not any(T.voted(a) for s in sinks for a in s['conds']) and not w.sender_uses and not w.ext_calls:
                s = sinks[0]
                if not any(x['var'] in auth for x in sinks) and all(_used(leaf, x['var'], w.entry) for x in sinks):
                    add('ACC_V15_OPEN_SETTER' if guarded else 'ACC_V15_LONE_SETTER', w, s, var=leaf.state[s['var']]['name'], guarded=sorted(x.entry.get('name') or '' for x in guarded or checked)[:6])
    seen, uniq = set(), []
    for f in out:
        k = f['pid'], f['contract'], f['fn_id']
        if k not in seen:
            seen.add(k); uniq.append(f)
    return uniq


def _is_setter(leaf, w):
    """Does the function only store its arguments in plain state variables?"""
    return bool(w.sinks) and all(s['kind'] == 'WRITE' and s['var'] in leaf.state and not s['keys'] and s['op'] == '=' and s['tags'] == {'param'} for s in w.sinks)


def _used(leaf, var, entry):
    """Is the variable read by a state-changing function other than its setter?"""
    for f in leaf.fns.values():
        if f['id'] != entry['id'] and f.get('stateMutability') != 'pure':
            text = [n for n in F._walk(f['body']) if n['nodeType'] == 'Identifier' and n.get('referencedDeclaration') == var]
            if text and not (len(f['body'].get('statements') or []) == 1 and f['body']['statements'][0]['nodeType'] == 'Return'):
                return True
    return False


def _pull(leaf, w, s, add):
    victim = _who(s['raw']['frm'])
    if len(victim) != 1 or w.always_reverts:
        return
    p = T.path(leaf, w, s)
    if not p <= {'open', 'lock', 'balance'}:
        return
    for a in s['raw_conds']:                                                # allowance(victim, msg.sender) is the consent of the victim
        if any(t.endswith('sender') for t in a[1]) and any(v in t for v in victim for t in a[1]):
            return
    if any(x['kind'] == 'EXTERNAL' and x['name'] not in F._TOKEN_CALLS and any(t & {'sender', 'origin'} for t in x['args']) for x in w.sinks):
        return
    gains = []
    for x in w.sinks:
        r = x['raw']
        if x['kind'] in ('SEND', 'TRANSFER_FROM') and x is not s:
            gains.append(r['to'])
        elif x['kind'] == 'WRITE' and r['keys'] and T.direction(x['node']) > 0:
            gains.append(set().union(*r['keys']))
        elif x['kind'] == 'EXTERNAL' and re.match(r'swap|mint|deposit|stake|addLiq', x['name'] or ''):
            gains += [t for t, n in zip(r['args'], x['node'].get('arguments') or []) if F.tid(n).startswith('t_address')]
    if any(victim & g for g in gains):
        return                                                              # the tokens are credited or sent back to their owner
    good = [g for g in gains if 'sender' in g or _who(g) and not _who(g) & victim]
    if good:
        add('ACC_V15_PULL_FROM', w, s, path=sorted(p), gains=[sorted(g) for g in good][:3])


def _sets(x):
    return [] if x is None else [x] if isinstance(x, set) else list(x)


def _cleared(leaf):
    """Names of the variables and struct members that some function deletes or sets to zero."""
    out = set()
    for f in leaf.fns.values():
        for n in F._walk(f['body']):
            e = None
            if n['nodeType'] == 'UnaryOperation' and n.get('operator') == 'delete':
                e = n['subExpression']
            elif n['nodeType'] == 'Assignment' and T.is_zero(n['rightHandSide']):
                e = n['leftHandSide']
            if e:
                out.add(e.get('memberName') or e.get('name'))
    return out - {None}


def _callback(leaf, w, add):
    acts = [s for s in w.sinks if s['kind'] in ('APPROVE', 'SEND', 'TRANSFER_FROM', 'LOW') or s['kind'] == 'EXTERNAL' and s['name'] not in _READ | {'permit'} and 'view' not in F.tstr(F.callee(s['node'])[0])]
    acts = [s for s in acts if any('param' in x for x in [s.get('to') or set(), s.get('target') or set(), s.get('token') or set(), s.get('frm') or set()] + (s.get('args') or []))]
    if not acts or w.always_reverts:
        return
    if all(s['kind'] == 'LOW' and 'delegate' in s['low'] and 'param' not in s['target'] for s in acts):
        return                                                              # the checks may be in the code that is delegated to
    if all(s['kind'] == 'APPROVE' or s['kind'] == 'EXTERNAL' and s['name'] in _APPROVE for s in acts) and not any('param' in s['to'] for s in acts if s['kind'] == 'APPROVE'):
        return                                                              # it only lets the fixed lender take its loan back
    name = w.entry['name']
    conds = [a for s in w.sinks for a in s['conds'] if {'sender', 'origin', 'state', 'sig', 'asm', 'unknown'} & a[1] or any(t.endswith(':sender') for t in a[1])]
    looks = any({'sender', 'origin', 'unknown', 'asm', 'sig', 'hash'} & a[1] or any(t.endswith(':sender') for t in a[1]) for a in conds) or w.sender_uses \
        or any(t & {'sender', 'unknown'} for s in w.sinks for _, t in s['ext_before'])
    if not looks:
        paid_only = all(s['kind'] == 'SEND' and s['to'] == {'sender'} for s in acts)
        if not any(T.judge(leaf, a) == 'guard' for a in conds) and not any(T.judge(leaf, a) == 'state' for a in conds):
            add('ACC_V15_CALLBACK_CALLER', w, acts[0], acts=sorted({s.get('name') or s['kind'] for s in acts}), repay_only=paid_only)
        return
    if name not in _LOAN:
        return
    checks = [a for a in conds if 'sender' in a[1]]
    if 'V3Flash' in name and not all(a[1] <= {'sender', 'param'} for a in checks):
        return                                                              # a V3 pool calls back only the contract that asked it for the loan
    if not checks or any({'unknown', 'sig', 'origin'} & a[1] or {'hash', 'state'} <= a[1] and 'sender' not in a[1] for a in conds):
        return
    raw = [a for s in w.sinks for a in s['raw_conds']]
    start = _LOAN[name]
    if start is not None and any('p:%d' % start in t for a in raw for t in a[1]):
        return
    if start is not None and any('p:%d' % start in x for s in w.sinks for k in ('target', 'to', 'frm', 'args', 'keys') for x in _sets(s['raw'].get(k))):
        return                                                              # it acts for the one who started the loan
    if _cleared(leaf) & {n.get('memberName') or n.get('name') for a in checks for n in F._walk(a[0]) if n['nodeType'] in ('Identifier', 'MemberAccess')} - {'msg', 'sender', None}:
        return                                                              # the expected caller is set for one loan and wiped after it
    if any('state' in a[1] and not {'sender', 'param', 'ext'} & a[1] for a in conds):
        return                                                              # a flag that the function that starts the loan may have set
    params = F.params_of(w.entry)
    data = {'p:%d' % i for i, p in enumerate(params) if F.tid(p).startswith('t_bytes')}
    used = [s for s in acts if any(data & x for x in [s['raw'].get(k) or set() for k in ('to', 'target', 'token', 'frm')] + (s['raw'].get('args') or []))]
    if not data & w.branches:                                               # data handed on to the agent of the user, or to an open function of its own
        used = [s for s in used if s['kind'] in ('APPROVE', 'SEND', 'TRANSFER_FROM') or not {'ext', 'self'} & (s.get('target') or set())]
    used = used or (acts if data & w.branches else [])                      # the data chooses what the contract does
    if used:
        add('ACC_V15_CALLBACK_START', w, used[0], acts=sorted({s.get('name') or s['kind'] for s in used}))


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
    """As ctu_ac.detect, behind RULES_V15_AC."""
    if not (enabled() if on is None else on):
        return []
    return sorted({f['pid'] for f in facts or [] if ls <= f['fn_line'] <= le and f['pid'] not in WEAK})
