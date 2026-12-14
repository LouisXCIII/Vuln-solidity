r"""ctx_dataflow_acc.py - G83. AccessControl by data flow on the solc AST: WHOSE funds move, to WHOM, and was the
caller-supplied address VALIDATED.

G82 showed text rules cannot tell `token.transfer(_to, amount)` paying out the contract's funds from a user moving their
own; or a whitelisted pool parameter from an attacker's contract. That needs, per function, the provenance of values
and the checks they passed. This module walks the solc AST of a file (both the legacy and the compact format, through
the accessors of the pipeline's solidity_cfg_dfg_builder) and, per reachable function, runs an order-preserving forward
taint pass:

  sources   PARAM:<name> (a caller argument), SENDER (msg.sender / _msgSender()), VALUE (msg.value)
  def-use   every assignment / declaration propagates the union of the taints of its right-hand side
  events    in execution order - conditions (require / assert / if, with early-exit polarity), modifier invocations and
            their arguments, value-moving calls (recipient, funds owner, amount), payments in, ledger debits, calls into
            a caller-supplied contract, credits to the caller

Defects (each the conjunction of the class definition's parts, fixed before measuring):
  DF_UNAUTH_PAYOUT     the CONTRACT's funds (transfer / safeTransfer / send / call{value} / a router swap) go to a
                       caller-chosen recipient (a parameter or msg.sender) - and the function has no access check, no
                       signature / proof, takes no payment, debits no ledger slot of the caller or the recipient, and
                       never validated the recipient
  DF_UNTRUSTED_CREDIT  a call into a contract the caller supplies (a parameter, not validated before the call), followed by
                       a credit to the caller (a ledger slot keyed by msg.sender raised, an internal call given msg.sender)
                       or a payout of contract funds to the caller
  DF_THIRDPARTY_SPEND  transferFrom / safeTransferFrom whose `from` is a parameter other than msg.sender, with no access
                       check and no condition involving `from` and the caller (an allowance / approval / operator check)
Only public / external (or pre-0.5 default-public) functions that are not view / pure / constant, not constructors or
initializers.
"""
import os
import re
import sys
from functools import lru_cache

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from solidity_cfg_dfg_builder import get_type, get_attr, get_children, get_field, is_old_format   # noqa: E402

VALUE_MEMBERS = {'transfer', 'safeTransfer', 'send', 'sendValue', 'transferFrom', 'safeTransferFrom', 'call'}
SWAP = re.compile(r'^swap\w*$')
SIG_CALLS = {'ecrecover', 'recover', 'tryRecover', 'verify', 'verifyCalldata', 'isValidSignatureNow', 'processProof'}
GUARD_CALLS = re.compile(r'^(?:hasRole|_checkOwner|_checkRole|_onlyOwner|onlyOwner\w*|_authorize\w*|isAuthorized|auth|requiresAuth)$')


# ---------------------------------------------------------------- AST helpers (both formats)
def _name(n):
    # legacy AST keeps the NODE TYPE in the top-level 'name' key; the identifier sits in attributes.name / .value
    if not isinstance(n, dict):
        return ''
    a = n.get('attributes')
    if isinstance(a, dict):
        v = a.get('name') or a.get('value')
        return v if isinstance(v, str) else ''
    v = n.get('name')
    return v if isinstance(v, str) else ''


def _member(n):
    return get_attr(n, 'member_name') or get_attr(n, 'memberName') or ''


def _expr_of_call(n):
    if not is_old_format(n):
        return n.get('expression')
    ch = get_children(n)
    return ch[0] if ch else None


def _args_of_call(n):
    if not is_old_format(n):
        return n.get('arguments') or []
    return get_children(n)[1:]


def _base_of_member(n):
    if not is_old_format(n):
        return n.get('expression')
    ch = get_children(n)
    return ch[0] if ch else None


def _src_start(n):
    try:
        return int(str(n.get('src', '')).split(':')[0])
    except ValueError:
        return -1


def _walk(n, depth=0):
    if depth > 200 or not isinstance(n, dict):
        return
    yield n
    for c in get_children(n):
        yield from _walk(c, depth + 1)


def _is_sender(n):
    t = get_type(n)
    if t == 'MemberAccess' and _member(n) == 'sender':
        b = _base_of_member(n)
        return get_type(b) == 'Identifier' and _name(b) == 'msg'
    if t == 'FunctionCall':
        e = _expr_of_call(n)
        return get_type(e) == 'Identifier' and _name(e) in ('_msgSender', 'msgSender')
    return False


def _is_value(n):
    if get_type(n) == 'MemberAccess' and _member(n) == 'value':
        b = _base_of_member(n)
        return get_type(b) == 'Identifier' and _name(b) == 'msg'
    return False


def _strip_cast(n):
    """payable(x) / address(x) / IERC20(x) -> x (one level)."""
    if get_type(n) == 'FunctionCall':
        e = _expr_of_call(n)
        a = _args_of_call(n)
        if len(a) == 1 and get_type(e) in ('Identifier', 'ElementaryTypeNameExpression', 'ElementaryTypeName'):
            nm = _name(e) or (get_attr(e, 'typeName') if isinstance(get_attr(e, 'typeName'), str) else '')
            if nm in ('payable', 'address') or (nm[:1].isupper()) or get_type(e) != 'Identifier':
                return a[0]
    return n


def _refs(n):
    """identifiers read in a subtree, plus SENDER / VALUE markers."""
    out = set()
    for m in _walk(n):
        if _is_sender(m):
            out.add('#SENDER')
        elif _is_value(m):
            out.add('#VALUE')
        elif get_type(m) == 'Identifier':
            nm = _name(m)
            if nm:
                out.add(nm)
    return out


def _index_base_and_key(n):
    """x[k] -> (base name, key subtree)."""
    if get_type(n) != 'IndexAccess':
        return None, None
    if not is_old_format(n):
        b, k = n.get('baseExpression'), n.get('indexExpression')
    else:
        ch = get_children(n)
        b, k = (ch[0] if ch else None), (ch[1] if len(ch) > 1 else None)
    while get_type(b) == 'IndexAccess':
        b = (b.get('baseExpression') if not is_old_format(b) else get_children(b)[0])
    while get_type(b) == 'MemberAccess':
        b = _base_of_member(b)
    return (_name(b) if get_type(b) == 'Identifier' else None), k


# ---------------------------------------------------------------- per-file structure
def _function_info(fn):
    if not is_old_format(fn):
        vis = fn.get('visibility') or ''
        mut = fn.get('stateMutability') or ''
        kind = fn.get('kind') or ('constructor' if fn.get('isConstructor') else 'function')
        name = fn.get('name') or ''
        params = [(p.get('name'), _type_str(p)) for p in ((fn.get('parameters') or {}).get('parameters') or [])]
        mods = [(_name(m.get('modifierName') or {}) , m.get('arguments') or []) for m in (fn.get('modifiers') or [])]
        body = fn.get('body')
    else:
        a = fn.get('attributes') or {}
        vis = a.get('visibility') or ''
        mut = a.get('stateMutability') or ('view' if a.get('constant') else '')
        kind = 'constructor' if a.get('isConstructor') else 'function'
        name = a.get('name') or ''
        ch = get_children(fn)
        pl = next((c for c in ch if get_type(c) == 'ParameterList'), None)
        params = [(get_attr(d, 'name'), _type_str(d)) for d in (get_children(pl) if pl else [])]
        mods = []
        for c in ch:
            if get_type(c) == 'ModifierInvocation':
                cc = get_children(c)
                mods.append((_name(cc[0]) if cc else '', cc[1:]))
        body = next((c for c in ch if get_type(c) == 'Block'), None)
    return dict(name=name, vis=vis, mut=mut, kind=kind, params=params, mods=mods, body=body)


def _type_str(d):
    if not isinstance(d, dict):
        return ''
    td = d.get('typeName')
    if isinstance(td, dict):
        return td.get('name') or (td.get('pathNode') or {}).get('name') or get_attr(td, 'name') or get_attr(td, 'type') or ''
    a = d.get('attributes') or {}
    return a.get('type') or ''


def _is_sender_compare(n):
    if get_type(n) != 'BinaryOperation':
        return False
    op = get_attr(n, 'operator')
    if op not in ('==', '!='):
        return False
    return any(_is_sender(m) for m in _walk(n))


INIT_MODS = re.compile(r'^(?:initializer|reinitializer|onlyInitializing|initializerOnly|notInitialized|whenNotInitialized|'
                       r'uninitialized|onlyUninitialized|initOnce|onlyOnce)$')     # G85: OpenZeppelin's vocabulary and kin
_NOT_ROLE = VALUE_MEMBERS | {'approve', 'safeApprove', 'mint', 'burn', 'transferAndCall', 'deposit', 'withdraw'}


def _cond_calls(c, depth=0):
    """the calls that ARE a boolean condition: `f(..)`, `!f(..)`, `f(..) && g(..)` - not numeric comparisons."""
    if depth > 8 or not isinstance(c, dict):
        return
    t = get_type(c)
    if t == 'FunctionCall':
        yield c
    elif t == 'UnaryOperation' and get_attr(c, 'operator') == '!':
        for ch in get_children(c):
            yield from _cond_calls(ch, depth + 1)
    elif t == 'BinaryOperation' and get_attr(c, 'operator') in ('&&', '||'):
        for ch in get_children(c):
            yield from _cond_calls(ch, depth + 1)


def _sender_role_check(node):
    """G85 (Lido `auth(ROLE)`: `require(ACL.has(role, msg.sender))`): a condition that IS a call handed msg.sender -
    a role / whitelist lookup - checks the caller. Value moves (`require(token.transferFrom(msg.sender, ..))`) are not."""
    for m in _walk(node):
        conds = []
        if get_type(m) == 'FunctionCall':
            e = _expr_of_call(m)
            if get_type(e) == 'Identifier' and _name(e) in ('require', 'assert') and _args_of_call(m):
                conds.append(_args_of_call(m)[0])
        elif get_type(m) == 'IfStatement':
            c = m.get('condition') if not is_old_format(m) else (get_children(m)[0] if get_children(m) else None)
            if c is not None:
                conds.append(c)
        for c in conds:
            for call in _cond_calls(c):
                e = _expr_of_call(call)
                nm = _name(e) if get_type(e) == 'Identifier' else _member(e) if get_type(e) == 'MemberAccess' else ''
                if nm in _NOT_ROLE or nm in ('require', 'assert'):
                    continue
                if any(_is_sender(x) for a in _args_of_call(call) for x in _walk(a)):
                    return True
    return False


def _always_reverts(body):
    """G85 (1inch `simulateCalls`): a body whose last statement is an unconditional revert / throw changes nothing."""
    st = (body.get('statements') or []) if not is_old_format(body) else get_children(body)
    if not st:
        return False
    last = st[-1]
    t = get_type(last)
    if t in ('RevertStatement', 'Throw'):
        return True
    if t == 'ExpressionStatement':
        x = last.get('expression') if not is_old_format(last) else (get_children(last)[0] if get_children(last) else None)
        if get_type(x) == 'FunctionCall' and get_type(_expr_of_call(x)) == 'Identifier' and _name(_expr_of_call(x)) == 'revert':
            return True
    return False


def _exits(stmt, depth=0):
    """the statement stops the call: revert / throw / return, or a block that starts with one."""
    if depth > 4 or not isinstance(stmt, dict):
        return False
    t = get_type(stmt)
    if t in ('Throw', 'RevertStatement', 'Return'):
        return True
    if t == 'Block':
        st = (stmt.get('statements') or []) if not is_old_format(stmt) else get_children(stmt)
        return bool(st) and _exits(st[0], depth + 1)
    if t == 'ExpressionStatement':
        x = stmt.get('expression') if not is_old_format(stmt) else (get_children(stmt)[0] if get_children(stmt) else None)
        return get_type(x) == 'FunctionCall' and get_type(_expr_of_call(x)) == 'Identifier' and _name(_expr_of_call(x)) == 'revert'
    return False


def if_parts(n):
    if not is_old_format(n):
        return n.get('condition'), n.get('trueBody'), n.get('falseBody')
    ch = get_children(n)
    return (ch[0] if ch else None), (ch[1] if len(ch) > 1 else None), (ch[2] if len(ch) > 2 else None)


def branch_only_compares(node):
    """G86 (ATN / DSToken `if (src != msg.sender) { allowance -= wad; }`): ids of the sender comparisons that only CHOOSE a
    path - the condition of an `if` whose branch does not stop the call, compared with != - and so restrict no caller.
    `if (msg.sender != owner) throw;`, `require(msg.sender == owner)` and `if (msg.sender == owner) { .. }` still guard."""
    out = set()
    for m in _walk(node):
        if get_type(m) != 'IfStatement':
            continue
        c, tb, fb = if_parts(m)
        if c is None or _exits(tb) or _exits(fb):
            continue
        cmps = [x for x in _walk(c) if _is_sender_compare(x)]
        if cmps and all(get_attr(x, 'operator') == '!=' for x in cmps):
            out |= {id(x) for x in cmps}
    return out


def _sender_guarding(body):
    """the subtree checks the sender: a sender (in)equality, a role / owner check call, or a signature / proof."""
    branch = branch_only_compares(body)
    for m in _walk(body):
        if _is_sender_compare(m) and id(m) not in branch:
            return True
        if get_type(m) == 'FunctionCall':
            e = _expr_of_call(m)
            nm = _name(e) if get_type(e) == 'Identifier' else _member(e) if get_type(e) == 'MemberAccess' else ''
            if GUARD_CALLS.match(nm or '') or nm in SIG_CALLS:
                return True
    return _sender_role_check(body)


class _PosEvents(list):
    """G85: events that remember the offset of the statement being visited when each was appended (cur[0])."""
    def __init__(self):
        super().__init__()
        self.pos, self.cur = [], [0]

    def append(self, e):
        super().append(e)
        self.pos.append(self.cur[0])


def analyse_file(ast, source_bytes, at_out=None):
    """-> {function start line (1-based): set of defect ids} for every reachable function in the AST.
    at_out (G85, anchor layer): filled with {function start line: {defect: line of the statement that makes it}}."""
    if not isinstance(ast, dict):
        return {}
    def line_of(off):
        return source_bytes.count(b'\n', 0, max(0, off)) + 1
    contracts = [n for n in _walk(ast) if get_type(n) == 'ContractDefinition']
    cnames = frozenset(_name(c) for c in contracts)
    out = {}
    for c in contracts:
        cname = _name(c)
        guard_mods, mod_nodes = set(), {}
        state_vars = set()
        for m in get_children(c) if is_old_format(c) else (c.get('nodes') or []):
            t = get_type(m)
            if t == 'ModifierDefinition':
                mod_nodes[_name(m)] = m
                if _sender_guarding(m):
                    guard_mods.add(_name(m))
            elif t == 'VariableDeclaration':
                state_vars.add(_name(m))
        for fn in (get_children(c) if is_old_format(c) else (c.get('nodes') or [])):
            if get_type(fn) != 'FunctionDefinition':
                continue
            info = _function_info(fn)
            if info['body'] is None:
                continue
            if info['kind'] in ('constructor', 'fallback', 'receive') and info['kind'] == 'constructor':
                continue
            if info['name'] and info['name'] == cname:
                continue                                         # 0.4 named constructor
            if re.match(r'^initiali[sz]e', info['name'] or '') or any(INIT_MODS.match(m or '') for m, _a in info['mods']):
                continue
            if _always_reverts(info['body']):
                continue
            if info['vis'] in ('internal', 'private') or info['mut'] in ('view', 'pure', 'constant'):
                continue
            at = {}
            defects = analyse_function(info, guard_mods, state_vars, at, cnames)
            if defects:
                out[line_of(_src_start(fn))] = defects
                if at_out is not None:
                    at_out[line_of(_src_start(fn))] = {k: line_of(v) for k, v in at.items()}
    return out


def analyse_function(info, guard_mods, state_vars, at=None, contract_names=()):
    params = {p: t for p, t in info['params'] if p}
    guarded = any(m in guard_mods or re.match(r'^only[A-Z_]', m or '') for m, _a in info['mods']) or _sender_guarding(info['body'])
    # G85 (Loopring transferToken `isVersioned(msg.sender)`): a modifier handed msg.sender is a check on the caller
    guarded = guarded or any(any(_is_sender(x) for a in args for x in _walk(a)) for _m, args in info['mods'])
    validated = set()
    for m, args in info['mods']:                              # a parameter passed to a modifier is checked by it
        for a in args:
            validated |= _refs(a) & set(params)
    taint = {p: {'PARAM:' + p} for p in params}
    events = _PosEvents()

    def tset(n):
        s = set()
        for r in _refs(n):
            if r == '#SENDER':
                s.add('SENDER')
            elif r == '#VALUE':
                s.add('VALUE')
            else:
                s |= taint.get(r, set())
        return s

    def _lookup_keys(x):
        """keys of a storage lookup used as a truth value: m[p], !m[p], m[p] ==/!= literal or address(0)."""
        t = get_type(x)
        if t == 'UnaryOperation' and get_attr(x, 'operator') == '!':
            return _lookup_keys(x.get('subExpression') if not is_old_format(x) else get_children(x)[0])
        if t == 'IndexAccess':
            _b, k = _index_base_and_key(x)
            return _refs(k) if k is not None else set()
        if t == 'BinaryOperation' and get_attr(x, 'operator') in ('==', '!='):
            sides = [x.get('leftExpression'), x.get('rightExpression')] if not is_old_format(x) else get_children(x)[:2]
            idx = [sd for sd in sides if get_type(sd) == 'IndexAccess']
            lit = [sd for sd in sides if get_type(sd) in ('Literal', 'FunctionCall')]
            if idx and lit:
                return _lookup_keys(idx[0])
            rs = set().union(*[_refs(sd) for sd in sides if sd is not None]) if sides else set()
            if rs & state_vars:                               # p == storedAddress
                return rs & set(params)
        if t == 'BinaryOperation' and get_attr(x, 'operator') in ('&&', '||'):
            sides = [x.get('leftExpression'), x.get('rightExpression')] if not is_old_format(x) else get_children(x)[:2]
            return set().union(*[_lookup_keys(sd) for sd in sides if sd is not None])
        return set()

    def note_condition(cond, early_exit):
        """records the condition; a parameter is VALIDATED when the condition looks it up in storage as a truth value
        (whitelist[p], !blacklist[p], registry[p] != address(0)) or compares it with a stored value (p == stored)."""
        ids = _refs(cond)
        for m in _walk(cond):
            if get_type(m) == 'FunctionCall':
                e = _expr_of_call(m)
                if get_type(e) == 'Identifier' and _name(e) in ('keccak256', 'sha256', 'sha3', 'ripemd160'):
                    events.append(('auth', set()))         # G83 fix 2: a hash-preimage (secret) check authorises
            if get_type(m) == 'IndexAccess':
                _b, k = _index_base_and_key(m)
                if k is not None and (_is_sender(k) or 'SENDER' in tset(k)):
                    events.append(('entitled', set()))     # G83 fix 4: a lookup keyed by the caller - an entitlement check
                elif k is not None:
                    events.append(('entitled_param', _refs(k) & set(params)))   # G83b: shares[_recipient] > 0
            if get_type(m) == 'FunctionCall' and any(_is_sender(a) for a in _args_of_call(m)):
                events.append(('entitled', set()))         # G83b: require(_owns(msg.sender, id)) - an ownership check
        for r in _lookup_keys(cond):
            if r in params:
                validated.add(r)
            for src in taint.get(r, ()):
                if src.startswith('PARAM:'):
                    validated.add(src[6:])
        events.append(('cond', ids))

    def visit(n, depth=0):
        if depth > 120 or not isinstance(n, dict):
            return
        t = get_type(n)
        if t == 'IfStatement':
            cond = n.get('condition') if not is_old_format(n) else (get_children(n)[0] if get_children(n) else None)
            if cond is not None:
                note_condition(cond, True)
            for c in get_children(n):
                if c is not cond:
                    visit(c, depth + 1)
            return
        if t == 'VariableDeclarationStatement':
            if not is_old_format(n):
                decls, init = n.get('declarations') or [], n.get('initialValue')
            else:
                ch = get_children(n)
                decls, init = ([c for c in ch if get_type(c) == 'VariableDeclaration'],
                               ch[-1] if ch and get_type(ch[-1]) != 'VariableDeclaration' else None)
            if init is not None:
                visit(init, depth + 1)
                s = tset(init)
                if get_type(init) == 'IndexAccess':
                    _b, k = _index_base_and_key(init)
                    if k is not None and (_is_sender(k) or 'SENDER' in tset(k)):
                        s = s | {'SENDER_SLOT'}
                for d in decls:
                    if isinstance(d, dict) and _name(d):
                        taint[_name(d)] = set(s)
            return
        if t == 'Assignment':
            lhs = n.get('leftHandSide') if not is_old_format(n) else get_children(n)[0]
            rhs = n.get('rightHandSide') if not is_old_format(n) else get_children(n)[1]
            visit(rhs, depth + 1)
            events.cur[0] = _src_start(n)
            op = get_attr(n, 'operator', '=')
            base, key = _index_base_and_key(lhs)
            if base is not None:
                kt = tset(key) if key is not None else set()
                zero = get_type(rhs) == 'Literal' and str(get_attr(rhs, 'value')) in ('0', 'false')
                if 'SENDER' in kt:
                    events.append(('entitled', set()))     # G83b: the caller's own slot is accounted (debit or payouts +=)
                if op == '-=' or zero:
                    events.append(('debit', kt))
                elif op == '+=' or op == '=':
                    keys_all = set()
                    x = lhs
                    while get_type(x) == 'IndexAccess':
                        _bb, kk = _index_base_and_key(x)
                        keys_all |= _refs(kk) if kk is not None else set()
                        x = x.get('baseExpression') if not is_old_format(x) else get_children(x)[0]
                    # G86 (FeeCollector `TokenInfo storage t = tokenInfo[erc20]; t.balances[msg.sender] = ..`): a slot reached
                    # through a storage pointer keyed by a parameter is keyed by that parameter too
                    via = {'KEY:' + x[6:] for x in taint.get(base, ()) if x.startswith('PARAM:')} if base else set()
                    events.append(('credit', kt | {'KEY:' + r for r in keys_all} | via))
            elif get_type(lhs) == 'MemberAccess' and 'SENDER_SLOT' in tset(_base_of_member(lhs) or {}):
                events.append(('entitled', set()))         # entry.claimed = ... through `Entry storage entry = entries[msg.sender]`
            elif get_type(lhs) == 'Identifier':
                taint[_name(lhs)] = tset(rhs) | (taint.get(_name(lhs), set()) if op != '=' else set())
            return
        if t == 'FunctionCall':
            for c in get_children(n):
                visit(c, depth + 1)
            events.cur[0] = _src_start(n)
            e = _expr_of_call(n)
            args = _args_of_call(n)
            fname = _name(e) if get_type(e) == 'Identifier' else ''
            if fname in ('require', 'assert') and args:
                note_condition(args[0], False)
                return
            if fname in SIG_CALLS:
                events.append(('auth', set()))
            if get_type(e) == 'Identifier' and fname and not fname[:1].isupper() and fname not in ('require', 'assert', 'revert', 'keccak256', 'sha256', 'abi', 'payable', 'address'):
                if args and _is_sender(args[0]) and re.match(r'^_?(?:transfer|burn|spend|debit|withdraw|sub)\w*$', fname, re.I):
                    events.append(('debit', {'SENDER'}))          # G83 fix 3: _transfer(msg.sender, this, x) debits the caller
                elif any(_is_sender(a) for a in args):
                    # internal helper handed msg.sender (_applyStake(msg.sender, x)); G86 (Exchange `balanceAdd(token, msg.sender,
                    # amount)`): the helper's other address arguments key the slot it credits
                    events.append(('credit', {'SENDER'} | {'KEY:' + r for a in args if not _is_sender(a) for r in _refs(a)
                                                           if r in params}))
            if get_type(e) == 'FunctionCallOptions' or (not is_old_format(n) and get_type(e) == 'FunctionCallOptions'):
                e = e.get('expression')
            if get_type(e) != 'MemberAccess':
                return
            mem = _member(e)
            base = _base_of_member(e)
            if mem in SIG_CALLS:
                events.append(('auth', set()))
            # call into a caller-supplied contract
            sb = _strip_cast(base)
            # G85 (Aqar `_amount.mul(price)`): a library call on a uint parameter is arithmetic, not a call into a contract
            if get_type(sb) == 'Identifier' and _name(sb) in params and mem not in ('transfer', 'send', 'call', 'sendValue') \
                    and not re.match(r'^(?:u?int\d*|bool|bytes\d*|string|uint256\[\]|string memory)$', (params.get(_name(sb)) or '').strip()):
                events.append(('untrusted_call', {_name(sb)}))
            if get_type(base) == 'Identifier' and _name(base) in ('super', 'this'):
                return                                     # G83 fix 1: an inherited call moves the user ledger, not contract funds
            if get_type(base) == 'Identifier' and _name(base) in contract_names:
                return                                     # G85: `AbstractToken.transfer(..)` runs the base's code, like super
            if mem in VALUE_MEMBERS or SWAP.match(mem or ''):
                rec, owner = None, 'contract'
                if mem in ('transferFrom', 'safeTransferFrom'):
                    frm = args[0] if args else None
                    rec = args[1] if len(args) > 1 else None
                    ft = tset(frm) if frm is not None else set()
                    if 'SENDER' in ft:
                        owner = 'caller'
                        events.append(('payment', set()))
                    elif any(x.startswith('PARAM:') for x in ft):
                        owner = 'third:' + ','.join(sorted(x[6:] for x in ft if x.startswith('PARAM:')))
                    else:
                        owner = 'contract'
                elif mem in ('transfer', 'safeTransfer') and len(args) >= 2:
                    rec = args[0]
                elif mem in ('transfer', 'send', 'sendValue') and len(args) == 1:
                    rec = base
                elif mem == 'call':
                    rec = base
                elif SWAP.match(mem or ''):
                    rec = next((a for a in args if tset(a) & {'SENDER'} or any(x.startswith('PARAM:') and params.get(x[6:], '').startswith('address') for x in tset(a))), None)
                if owner == 'contract' and any(_is_sender(a) for a in args if a is not rec):
                    owner = 'caller'                       # G83b: layer.transfer(_to, msg.sender, id) moves the caller's asset
                if rec is not None:
                    _sbm = _strip_cast(base)
                    events.append(('move', dict(owner=owner, rec=tset(_strip_cast(rec)) | ({'SENDER'} if _is_sender(_strip_cast(rec)) else set()),
                                                via=_name(_sbm) if get_type(_sbm) == 'Identifier' else None)))
            return
        for c in get_children(n):
            visit(c, depth + 1)

    visit(info['body'])
    paid = '#VALUE' in _refs(info['body']) or any(k == 'payment' for k, _ in events)
    authed = guarded or any(k == 'auth' for k, _ in events)
    entitled = any(k == 'entitled' for k, _ in events)
    debit_keys = set().union(*[v for k, v in events if k == 'debit']) if any(k == 'debit' for k, _ in events) else set()
    defects = set()
    for i, (k, v) in enumerate(events):
        if k == 'move' and v['owner'] == 'contract' and not authed and not paid:
            rec = v['rec']
            chosen = {x[6:] for x in rec if x.startswith('PARAM:')}
            ent_params = set().union(*[v2 for k2, v2 in events if k2 == 'entitled_param']) if any(k2 == 'entitled_param' for k2, _ in events) else set()
            if (chosen or 'SENDER' in rec) and not (debit_keys & (rec | {'SENDER'})) and not (chosen & validated) \
                    and not entitled and not (chosen and chosen <= ent_params):
                defects.add('DF_UNAUTH_PAYOUT')
                if at is not None:
                    at.setdefault('DF_UNAUTH_PAYOUT', events.pos[i])
        if k == 'move' and v['owner'].startswith('third:') and not authed:
            frm = set(v['owner'][6:].split(','))
            checked = any(k2 == 'cond' and (v2 & frm) and ('#SENDER' in v2 or v2 & {'SENDER'}) for k2, v2 in events[:i]) or bool(frm & validated)
            # G85 (TestIco buyWithTokensBy): what is taken from `from` is credited to `from` - the owner is paid, not robbed
            checked = checked or any(k2 == 'credit' and ({'PARAM:' + f for f in frm} & v2) for k2, v2 in events)
            if not checked:
                defects.add('DF_THIRDPARTY_SPEND')
                if at is not None:
                    at.setdefault('DF_THIRDPARTY_SPEND', events.pos[i])
        if k == 'untrusted_call' and not (v & validated) and not authed:
            later = events[i + 1:]
            if any(k2 == 'credit' and 'SENDER' in v2 and not any(('KEY:' + u) in v2 for u in v) for k2, v2 in later) or \
               any(k2 == 'move' and v2['owner'] == 'contract' and 'SENDER' in v2['rec'] and v2.get('via') not in v for k2, v2 in later):
                # G86 (FeeCollector claimCurrentEpoch): paying out the untrusted token ITSELF pays in that token - harmless;
                # OlympusDao pays out `token_.underlying()`, a real token the fake one names
                defects.add('DF_UNTRUSTED_CREDIT')
                if at is not None:
                    at.setdefault('DF_UNTRUSTED_CREDIT', events.pos[i])
    return defects
