r"""ctx_interproc_acc.py - G84. AccessControl across functions and contracts.

G83's data-flow pass sees one function body. The DeFi incidents it still missed are outside that body: an Ownable
hierarchy whose guard variable is written by an unguarded override (ROI), a public mint that reaches `_mint` in an
inherited ERC20 (Shezmu), a flash-loan callback that never checks who started the loan (EFLeverVault, Moonhacker), a
setter of the address another contract's modifier compares the sender with (NGFS). This module:

  Project    parses every file of a project (a victim's verified sources, an audit directory, or one file) with the
             parse-only AST (ctx_ast), indexes contracts, and linearises inheritance (both AST formats)
  summaries  for every internal function reached, the same event visitor runs with the formal parameters as sources
             ARG:i; at a call site `f(...)` / `super.f(...)` resolved in the hierarchy the summary is applied with the
             actual arguments' taints (memoised, depth <= 4)
  guards     a modifier guards if its body - or an internal function it calls - compares msg.sender; guard VARIABLES are
             the state variables compared with msg.sender anywhere in the hierarchy (a getter `owner()` resolves to the
             state variable it returns)

Detectors, per reachable (public / external / pre-0.5 default) state-changing function that is not a constructor:
  DF_UNAUTH_MINT          unguarded, no payment, raises a supply variable (totalSupply / _totalSupply / supply) - directly
                          or through an internal callee such as an inherited `_mint` - for an account the caller chooses
  DF_GUARDVAR_WRITE       unguarded and not an initializer-once, assigns (directly or through a callee) a guard variable of
                          the hierarchy from a caller-chosen value (a parameter or msg.sender)
  DF_UNVALIDATED_CALLBACK a flash-loan / swap callback (executeOperation, receiveFlashLoan, onFlashLoan, *Callback, *Call)
                          that moves funds or writes state, and checks neither that it started the loan (initiator ==
                          address(this)) nor a state flag set when it did
  DF_UNAUTH_PAYOUT        G83's definition, now also through internal callees (a helper that pays its parameter)
"""
import os
import re
import sys
from functools import lru_cache

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ctx_ast import get_ast                                                   # noqa: E402
from ctx_dataflow_acc import (_name, _member, _expr_of_call, _args_of_call, _base_of_member, _src_start, _walk,  # noqa: E402
                              _is_sender, _is_value, _strip_cast, _refs, _index_base_and_key, _function_info,
                              _is_sender_compare, get_type, get_attr, get_children, is_old_format, SIG_CALLS, GUARD_CALLS,
                              VALUE_MEMBERS, SWAP, INIT_MODS, _sender_role_check, _always_reverts, if_parts, _exits)

SUPPLY = re.compile(r'^_?(?:total_?[Ss]upply|totalSupply_|supply|_supply|totalTokens)$')
CALLBACK = re.compile(r'^(?:executeOperation|receiveFlashLoan|onFlashLoan|\w*[Ff]lash\w*[Cc]all\w*|uniswapV[23]\w*Call\w*|'
                      r'pancake\w*Call\w*|\w+SwapCallback|DPPFlashLoanCall|DVMFlashLoanCall|hook\w*|onERC\d+Received)$')
BUILTIN = {'require', 'assert', 'revert', 'keccak256', 'sha256', 'sha3', 'ripemd160', 'ecrecover', 'abi', 'payable', 'address',
           'uint256', 'uint', 'int', 'bytes', 'string', 'bool', 'type', 'selfdestruct', 'suicide', 'blockhash', 'gasleft', 'new'}


def _nodes(c):
    return get_children(c) if is_old_format(c) else (c.get('nodes') or [])


def _bases(c):
    out = []
    if is_old_format(c):
        for ch in get_children(c):
            if get_type(ch) == 'InheritanceSpecifier':
                cc = get_children(ch)
                if cc:
                    out.append(_name(cc[0]))
    else:
        for b in c.get('baseContracts') or []:
            bn = b.get('baseName') or {}
            out.append(bn.get('name') or bn.get('namePath') or '')
    return [b.split('.')[-1] for b in out if b]


def _operands(n, depth=0):
    """G85 (GenevExch `hash`): the nodes compared, descending through index / member access and casts but NOT into a
    call's arguments - in `ecrecover(hash, v, r, s) == user` the guard is `user`, `hash` is data."""
    if depth > 12 or not isinstance(n, dict):
        return
    yield n
    t = get_type(n)
    if t == 'FunctionCall':
        e = _expr_of_call(n)
        args = _args_of_call(n)
        if get_type(e) == 'ElementaryTypeNameExpression' or (get_type(e) == 'Identifier' and _name(e) in ('address', 'payable')):
            for a in args:
                yield from _operands(a, depth + 1)
        return
    for ch in get_children(n):
        yield from _operands(ch, depth + 1)


_LL_MEMBERS = ('call', 'delegatecall', 'callcode')
_LL_LIB = ('functionCall', 'functionCallWithValue', 'functionDelegateCall')


def _lowlevel(n):
    """G86: a low-level call in any spelling -> (kind, target node, [calldata nodes]) or None.
    x.call(d)  x.call.value(v)(d)  x.call.gas(g).value(v)(d)  x.call{value: v}(d)  x.delegatecall(d)
    x.functionCall(d, ..)  Address.functionCall(x, d, ..)  (OpenZeppelin Address, as a library or `using for`)."""
    e = _expr_of_call(n)
    args = _args_of_call(n)
    for _ in range(4):
        if get_type(e) == 'FunctionCall' and get_type(_expr_of_call(e)) == 'MemberAccess' and _member(_expr_of_call(e)) in ('value', 'gas'):
            e = _base_of_member(_expr_of_call(e))
        elif get_type(e) == 'FunctionCallOptions':
            e = e.get('expression')
        else:
            break
    if get_type(e) != 'MemberAccess':
        return None
    mem, base = _member(e), _base_of_member(e)
    if mem in _LL_MEMBERS:
        return ('delegatecall' if mem != 'call' else 'call'), base, list(args)
    if mem in _LL_LIB:
        kind = 'delegatecall' if mem == 'functionDelegateCall' else 'call'
        if get_type(base) == 'Identifier' and _name(base) == 'Address':
            return (kind, args[0], list(args[1:2])) if len(args) >= 2 else None
        return (kind, base, list(args[:1])) if args else None
    return None


def _selector_nodes(data):
    """the part of the calldata that chooses WHICH function runs: in the 0.4 form call(bytes4(..), a, b) the first
    argument; in abi.encodeWithSelector / WithSignature / encodePacked(sel, ..) the first argument of the encoder;
    abi.encode(..) carries no selector; a bare bytes value is the whole calldata."""
    if not data:
        return []
    if len(data) > 1:
        return [data[0]]
    d = data[0]
    if get_type(d) == 'FunctionCall' and get_type(_expr_of_call(d)) == 'MemberAccess' and \
            get_type(_base_of_member(_expr_of_call(d))) == 'Identifier' and _name(_base_of_member(_expr_of_call(d))) == 'abi':
        m = _member(_expr_of_call(d))
        a = _args_of_call(d)
        if m == 'encode':
            return []
        if m == 'encodeCall':
            return a[:1]
        return a[:1]
    return [d]


# the project's own setter vocabulary, verbatim from acc_v2._V10_SETTER_NAME (repo root acc_v2.py:79)
SETTER_NAME = re.compile(r'^(?:set|update|change|add|remove|enable|disable|toggle|register|unregister|whitelist|blacklist|configure|'
                         r'pause|unpause|setup|approve[A-Z]|grant|revoke|transferOwnership|renounce)\w*$')
# G87b: guard modifiers by NAME, used only when the modifier's body is not in the project (Solmate `requiresAuth`, Yield
# `auth`, `isAllowed`): GUARD_CALLS' vocabulary plus the modifier spellings of the same checks
GUARD_MOD = re.compile(r'^(?:auth|requiresAuth|isAllowed|allowed|isAuthorized|authorized|restricted|onlyRole\w*|hasRole\w*|'
                       r'whenAuthorized|isAuth\w*|ownerOnly|adminOnly|governance\w*|onlyGov\w*|isOwner|isAdmin|checkRole\w*)$')
_ELEMENTARY = re.compile(r'^(?:u?int\d*|bool|bytes\d*|string)\b')
IDENT_PARAM = re.compile(r'^_?(?:sender|from|owner|account|user|holder|src|_?msgSender)$', re.I)
ALLOW_VOCAB = re.compile(r'(?i)allowance|_spendAllowance|isApprovedForAll|_isApprovedOrOwner|isApproved|approved|operator|'
                         r'_checkAuthorized|permit|relayer|delegate')   # acc_v2._V10_ALLOW plus Balancer's relayer approval


def _src_text(c, node):
    try:
        a, l = int(str(node.get('src', '0:0')).split(':')[0]), int(str(node.get('src', '0:0')).split(':')[1])
        return c['src'][a:a + l].decode('utf-8', 'replace')
    except Exception:
        return ''


# G88 hook vocabulary (ERC721 / ERC1155 / ERC777 / OpenZeppelin Address, TransferHelper): calls that hand control to a
# receiver. HOOK_SEL is the callback itself; HOOK_ENTRY the transfer that triggers it, with the receiver's argument index.
HOOK_SEL = {'onERC721Received', 'onERC1155Received', 'onERC1155BatchReceived', 'tokensReceived', 'tokensToSend',
            # G95: flash-loan / swap callbacks invoked on the borrower (Peapods / Barley flash -> callback)
            'callback', 'onFlashLoan', 'executeOperation', 'receiveFlashLoan', 'uniswapV2Call', 'pancakeCall', 'uniswapV3FlashCallback'}
FLASH_SEL = {'callback', 'onFlashLoan', 'executeOperation', 'receiveFlashLoan', 'uniswapV2Call', 'pancakeCall', 'uniswapV3FlashCallback'}
# G95b: FLASH_SEL feeds DF_FLASH_UNLOCKED only - in DF_STALE_EXPOSED every UniswapV2Pair.swap (locked, uniswapV2Call to `to`,
# reserves written after and public through getReserves) fired: control 13 -> 85 / 203
HOOK_ENTRY = {'_safeMint': 0, 'safeMint': 0, '_safeTransfer': 1, 'safeTransferFrom': 1, '_safeTransferFrom': 1,
              'safeBatchTransferFrom': 1, '_safeBatchTransferFrom': 1, '_mintBatch': 0, 'operatorSend': 1,
              'transferAndCall': 0}                                            # G89b: ERC667 onTokenTransfer
ETH_SEND = {'sendValue': 0, 'safeTransferETH': 0, '_safeTransferETH': 0, 'transferETH': 0, 'safeTransferNative': 0}
LOCK_MOD = re.compile(r'(?i)^(?:nonReentrant\w*|noReentran\w*|lock\w*|mutex|reentrancyGuard|guarded|nonreentrant|whenNotLocked)$')


# G89 router vocabulary: the argument positions of the minimum-out / minimum-amount guards (Uniswap V2 router, V3 router
# params structs by field name). QUOTE: on-chain price reads in the same transaction.
MIN_ARGS = {'swapExactTokensForTokens': (1,), 'swapExactTokensForETH': (1,), 'swapExactETHForTokens': (0,),
            'swapExactTokensForTokensSupportingFeeOnTransferTokens': (1,), 'swapExactTokensForETHSupportingFeeOnTransferTokens': (1,),
            'swapExactETHForTokensSupportingFeeOnTransferTokens': (0,), 'addLiquidity': (4, 5), 'addLiquidityETH': (2, 3),
            'removeLiquidity': (3, 4), 'removeLiquidityETH': (2, 3), 'removeLiquidityETHSupportingFeeOnTransferTokens': (2, 3)}
V3_MIN_FIELDS = {'amountOutMinimum', 'amount0Min', 'amount1Min'}
QUOTE = {'getAmountsOut', 'getAmountOut', 'getAmountsIn', 'quote', 'getReserves', 'quoteExactInput', 'quoteExactInputSingle',
         'slot0', 'getPrice', 'consult'}


def _min_guards(n):
    """-> the min-out argument nodes of a router call, or None when the call is not one."""
    e = _expr_of_call(n)
    if get_type(e) == 'FunctionCallOptions':
        e = e.get('expression')
    if get_type(e) != 'MemberAccess':
        return None
    mem, args = _member(e), _args_of_call(n)
    if mem in MIN_ARGS:
        return [args[i] for i in MIN_ARGS[mem] if i < len(args)]
    if mem.startswith('exact') and args:
        a = args[0]
        if get_type(a) == 'FunctionCall' and not is_old_format(a) and a.get('names'):
            return [v for k, v in zip(a.get('names') or [], a.get('arguments') or []) if k in V3_MIN_FIELDS]
    return None


# G93 read-only reentrancy vocabulary: pool views that are inconsistent while the pool is inside a callback (Curve
# get_virtual_price / calc_withdraw_one_coin - ChainSecurity advisory 2022; Balancer getRate / getPoolTokens - Balancer
# disclosure 2023), and the calls that make the read safe by tripping the pool's own lock first.
RO_VIEWS = {'get_virtual_price': 0, 'calc_withdraw_one_coin': 2, 'getRate': 0, 'getPoolTokens': 1}   # name -> the protocol's arity
# (G93b: cve's custom exchange-rate oracles `getRate("ETH")` are not Balancer's zero-argument getRate())
RO_GUARD = {'withdraw_admin_fees', 'claim_admin_fees', 'remove_liquidity', 'ensureNotInVaultContext', 'manageUserBalance',
            'checkReentrancy', '_checkReentrancy', 'ensureNotInVaultContext'}


def _field(n):
    """G94: the storage field an expression names - `token` -> ('token', None), `Channels[id].token` -> ('Channels', 'token')."""
    n = _strip_cast(n)
    mem = None
    while get_type(n) in ('MemberAccess', 'IndexAccess'):
        if get_type(n) == 'MemberAccess':
            mem = mem or _member(n)
            n = _base_of_member(n)
        else:
            n = n.get('baseExpression') if not is_old_format(n) else get_children(n)[0]
    return (_name(n), mem) if get_type(n) == 'Identifier' else None


class _PosList(list):
    """A list of events that records, for each append, the current statement offset here[0]."""
    def __init__(self):
        super().__init__()
        self.pos, self.here = [], [0]

    def append(self, e):
        super().append(e)
        self.pos.append(self.here[0])


class Project:
    def __init__(self, files):
        """files: list of (path, text)."""
        self.contracts = {}                 # name -> dict(node, path, src)
        self.file_ok = {}
        for path, text in files:
            ast, _v = get_ast(text, path)
            self.file_ok[path] = bool(ast)
            if not ast:
                continue
            b = text.encode('utf-8', 'surrogateescape')
            for c in _walk(ast):
                if get_type(c) == 'ContractDefinition':
                    self.contracts.setdefault(_name(c), dict(node=c, path=path, src=b, bases=_bases(c)))
        self._summ = {}
        self.anchor_at = {}                 # (path, function line) -> {defect: statement line}, filled by analyse_contract

    # -------------------------------------------------------------- hierarchy
    @lru_cache(maxsize=None)
    def linear(self, cname):
        out, seen = [], set()
        def dfs(n, d):
            if n in seen or d > 12 or n not in self.contracts:
                return
            seen.add(n); out.append(n)
            for b in reversed(self.contracts[n]['bases']):
                dfs(b, d + 1)
        dfs(cname, 0)
        return tuple(out)

    def members(self, cname, kind):
        for cn in self.linear(cname):
            for m in _nodes(self.contracts[cn]['node']):
                if get_type(m) == kind:
                    yield cn, m

    def find_function(self, cname, fname, skip_first=False, after=None):
        """resolve `fname` as the EVM would in a `cname` instance: the most derived definition in its linearisation.
        after: resolve `super.fname` called from code defined in contract `after` (the next one in cname's order)."""
        lin = self.linear(cname)
        start = lin.index(after) + 1 if after in lin else (1 if skip_first else 0)
        for i, cn in enumerate(lin):
            if i < start:
                continue
            for m in _nodes(self.contracts[cn]['node']):
                if get_type(m) == 'FunctionDefinition' and _function_info(m)['name'] == fname and _function_info(m)['body'] is not None:
                    return cn, m
        return None, None

    @lru_cache(maxsize=None)
    def state_vars(self, cname):
        # G97: `assumed_state` - snippet mode (a lone function wrapped in a contract): names the caller declares as state
        return frozenset(_name(m) for _cn, m in self.members(cname, 'VariableDeclaration')) | getattr(self, 'assumed_state', frozenset())

    @lru_cache(maxsize=None)
    def getter_var(self, cname, fname):
        """owner() -> _owner when the function only returns a state variable."""
        cn, fn = self.find_function(cname, fname)
        if fn is None:
            return None
        rets = [r for r in _walk(_function_info(fn)['body']) if get_type(r) == 'Return']
        ids = set().union(*[_refs(r) for r in rets]) if rets else set()
        sv = ids & self.state_vars(cname)
        return next(iter(sv)) if len(sv) == 1 else None

    @lru_cache(maxsize=None)
    def guard_vars(self, cname):
        """state variables compared with msg.sender anywhere in the hierarchy."""
        out = set()
        sv = self.state_vars(cname)
        for _cn, m in list(self.members(cname, 'ModifierDefinition')) + list(self.members(cname, 'FunctionDefinition')):
            for x in _walk(m):
                if _is_sender_compare(x):
                    for y in _operands(x):
                        if get_type(y) == 'Identifier' and _name(y) in sv:
                            out.add(_name(y))
                        if get_type(y) == 'FunctionCall' and get_type(_expr_of_call(y)) == 'Identifier':
                            g = self.getter_var(cname, _name(_expr_of_call(y)))
                            if g:
                                out.add(g)
        return frozenset(out)

    @lru_cache(maxsize=None)
    def guard_mods(self, cname):
        out = set()
        for _cn, m in self.members(cname, 'ModifierDefinition'):
            if self._checks_sender(cname, m, 0):
                out.add(_name(m))
        return frozenset(out)

    def _checks_sender(self, cname, node, depth):
        if _sender_role_check(node):
            return True
        for x in _walk(node):
            if _is_sender_compare(x):
                return True
            if get_type(x) == 'FunctionCall':
                e = _expr_of_call(x)
                nm = _name(e) if get_type(e) == 'Identifier' else _member(e) if get_type(e) == 'MemberAccess' else ''
                if GUARD_CALLS.match(nm or '') or nm in SIG_CALLS:
                    return True
                if depth < 3 and get_type(e) == 'Identifier' and nm not in BUILTIN:
                    _c, fn = self.find_function(cname, nm)
                    if fn is not None and self._checks_sender(cname, _function_info(fn)['body'], depth + 1):
                        return True
        return False

    # -------------------------------------------------------------- the event visitor (shared by summaries)
    def events(self, cname, info, sources, depth=0):
        """sources: {param name: taint set}. Returns (events, guarded_inside)."""
        ev, g, _pos = self.events_pos(cname, info, sources, depth)
        return ev, g

    def events_pos(self, cname, info, sources, depth=0):
        """As events(), plus pos[i] = byte offset (in the function's own file) of the statement that produced ev[i]:
        the assignment, the call, the condition - for an event a callee's summary contributed, the call site. The
        anchor layer puts the anchor on that line."""
        sv = self.state_vars(cname)
        taint = {k: set(v) for k, v in sources.items()}
        ev = _PosList()
        here = ev.here
        alias = {}          # G96: storage-pointer locals -> the state variable they point into
        guarded = [False]

        def tset(n):
            s = set()
            for r in _refs(n):
                if r == '#SENDER':
                    s.add('SENDER')
                elif r == '#VALUE':
                    s.add('VALUE')
                else:
                    s |= taint.get(r, set())
            # G89: a value computed from an on-chain quote in this transaction (what a sandwich moves)
            if any(get_type(x) == 'FunctionCall' and (_member(_expr_of_call(x)) if get_type(_expr_of_call(x)) == 'MemberAccess'
                                                      else _name(_expr_of_call(x))) in QUOTE for x in _walk(n)):
                s.add('QUOTE')
            return s

        def cond(c, branch_only=False):
            scmp = set()
            for x in _walk(c):
                if _is_sender_compare(x):
                    scmp |= _refs(x) - {'#SENDER', 'msg'}
            # G84: identifiers that are only compared with msg.sender are a lender check, not a state flag
            here[0] = _src_start(c)
            # G86: identifiers this condition checks AGAINST STATE the way a whitelist does - `allowed[x]`, `x == stored`,
            # `isAllowed(x)` with x its only argument - not a hook that merely receives x among others
            wl = set()
            for x in _walk(c):
                tx = get_type(x)
                if tx == 'IndexAccess':
                    b, k = _index_base_and_key(x)
                    if get_type(k) == 'Identifier' and (_refs(x) - {_name(k)}) & sv:
                        wl.add(_name(k))
                elif tx == 'BinaryOperation' and get_attr(x, 'operator') == '==':
                    ch = get_children(x)
                    for a, b2 in ((ch[0], ch[-1]), (ch[-1], ch[0])) if len(ch) >= 2 else ():
                        if get_type(_strip_cast(a)) == 'Identifier' and (_refs(b2) & sv):
                            wl.add(_name(_strip_cast(a)))
                elif tx == 'FunctionCall':
                    a = _args_of_call(x)
                    if len(a) == 1 and get_type(_strip_cast(a[0])) == 'Identifier':
                        fe = _expr_of_call(x)
                        if get_type(fe) == 'MemberAccess':
                            looks_up = bool(_refs(_base_of_member(fe)) & sv)          # registry.isAllowed(x)
                        elif get_type(fe) == 'Identifier':
                            _c2, f2 = self.find_function(cname, _name(fe))           # an internal lookup that reads state
                            b2 = _function_info(f2)['body'] if f2 is not None else None
                            looks_up = b2 is not None and bool(_refs(b2) & self.state_vars(cname))
                        else:
                            looks_up = False
                        if looks_up:                                                   # not isContract(x): no state
                            wl.add(_name(_strip_cast(a[0])))
            ev.append(('cond', _refs(c), tset(c), scmp, frozenset(wl)))
            if branch_only:
                return                     # G86: `if (src != msg.sender) { .. }` chooses a path, it restricts no caller
            if scmp or any(_is_sender_compare(x) for x in _walk(c)):
                guarded[0] = True
            elif self._checks_sender(cname, c, 1):
                guarded[0] = True          # G85 (replaceOwner `require(isOwner())`): the callee returns the sender check

        def apply_summary(cn, fn, args):
            fi = _function_info(fn)
            # G90: a callee is summarised in the context of the instance being analysed (cname, the leaf), not of the
            # contract that defines it - CToken.borrowFresh calls the virtual doTransferOut that only CErc20 implements;
            # in CToken's context it resolved to nothing and the token transfer vanished
            key = (cname, cn, fi['name'], len(fi['params']))
            if key not in self._summ:
                self._summ[key] = None                            # recursion guard
                srcs = {p: {'ARG:%d' % i} for i, (p, _t) in enumerate(fi['params']) if p}
                fi['_def'] = cn
                self._summ[key] = self.events(cname, fi, srcs, depth + 1) if depth < 4 else ([], False)   # positions: caller's call site
            s = self._summ[key]
            if not s:
                return
            sevs, sguard = s
            if sguard:
                guarded[0] = True
            if any(LOCK_MOD.match(m or '') for m, _a in fi['mods']):
                ev.append(('lock',))                              # G90: the callee holds a reentrancy lock
            # G85 (Akt.io: `_mint` overridden `internal override onlyOwner`): a callee behind a guard modifier guards the call
            # G88: and, as at the top level (G85), a modifier handed msg.sender (Gnosis MultiSig `ownerExists(msg.sender)`)
            if any(m in self.guard_mods(cname) or re.match(r'^only[A-Z_]', m or '') or
                   any(_is_sender(x) for a in _a for x in _walk(a)) for m, _a in fi['mods']):
                guarded[0] = True
            amap = {'ARG:%d' % i: tset(a) for i, a in enumerate(args)}
            def sub(t):
                out = set()
                for x in t:
                    out |= amap.get(x, {x}) if x.startswith('ARG:') else {x}
                return out
            for e in sevs:
                if e[0] in ('move',):
                    ev.append(('move', e[1], sub(e[2])))
                elif e[0] in ('mint', 'gwrite_t', 'credit', 'debit'):
                    ev.append((e[0], e[1], sub(e[2])))
                elif e[0] in ('payment', 'auth', 'entitled'):
                    ev.append(e)
                elif e[0] == 'swap_unprot':                     # G89: a helper that swaps unprotected
                    ev.append(e)
                elif e[0] == 'hook_stored':                     # G94
                    ev.append(e)
                elif e[0] == 'hook_777':
                    ev.append((e[0], e[1], sub(e[2])))
                elif e[0] in ('sread', 'lock'):                 # G90
                    ev.append(e)
                elif e[0] in ('hook', 'hook_tok'):              # G88: a helper that pays / mints to its parameter
                    ev.append((e[0], e[1], sub(e[2])))
                elif e[0] == 'arbcall':                         # G86: a helper that calls its parameter (GMT _forward)
                    ev.append(('arbcall', e[1], sub(e[2]), sub(e[3]), e[4]))

        def visit(n, d=0):
            if d > 150 or not isinstance(n, dict):
                return
            t = get_type(n)
            if t == 'Identifier' and (_name(n) in sv or _name(n) in alias):
                here[0] = _src_start(n)
                ev.append(('sread', alias.get(_name(n), _name(n))))      # G90: a state read, in order; G96: through a pointer
                return
            if t == 'IfStatement':
                c, tb, fb = if_parts(n)
                if c is not None:
                    visit(c, d + 1)      # G88: calls INSIDE the condition run too (`if (!(msg.sender.call.value(x)())) throw;`)
                    cmps = [x for x in _walk(c) if _is_sender_compare(x)]
                    cond(c, branch_only=bool(cmps) and not _exits(tb) and not _exits(fb)
                         and all(get_attr(x, 'operator') == '!=' for x in cmps))
                for ch in get_children(n):
                    if ch is not c:
                        visit(ch, d + 1)
                return
            if t == 'VariableDeclarationStatement':
                if not is_old_format(n):
                    decls, init = n.get('declarations') or [], n.get('initialValue')
                else:
                    ch = get_children(n)
                    decls, init = ([x for x in ch if get_type(x) == 'VariableDeclaration'],
                                   ch[-1] if ch and get_type(ch[-1]) != 'VariableDeclaration' else None)
                if init is not None:
                    visit(init, d + 1)
                    s = tset(init)
                    for dd in decls:
                        if isinstance(dd, dict) and _name(dd):
                            taint[_name(dd)] = set(s)
                            loc = dd.get('storageLocation') if not is_old_format(dd) else (dd.get('attributes') or {}).get('storageLocation')
                            if loc == 'storage' and len(decls) == 1:
                                f0 = _field(init)
                                if f0 and (f0[0] in sv or f0[0] in alias):
                                    alias[_name(dd)] = alias.get(f0[0], f0[0])   # G96: `Balance storage b = supplyBalances[u][a]`
                return
            if t == 'Assignment':
                lhs = n.get('leftHandSide') if not is_old_format(n) else get_children(n)[0]
                rhs = n.get('rightHandSide') if not is_old_format(n) else get_children(n)[1]
                visit(rhs, d + 1)
                here[0] = _src_start(n)
                op = get_attr(n, 'operator', '=')
                base, key = _index_base_and_key(lhs)
                if base is not None and base in alias:
                    base = alias[base]                                    # G96: `p.arr[i] = x` through a storage pointer
                if base is not None:
                    kt = tset(key) if key is not None else set()
                    if 'SENDER' in kt:
                        ev.append(('entitled',))
                    zero = get_type(rhs) == 'Literal' and str(get_attr(rhs, 'value')) in ('0', 'false')
                    ev.append(('debit' if (op == '-=' or zero) else 'credit', base, kt))
                elif get_type(lhs) == 'Identifier':
                    nm = _name(lhs)
                    if nm in sv:
                        # G84 fix: `totalSupply = totalSupply.sub(v)` (burn) is not a mint - only += or a sum on the right
                        up = op == '+=' or (op == '=' and (any(get_type(x) == 'BinaryOperation' and get_attr(x, 'operator') == '+' for x in _walk(rhs))
                                                          or any(get_type(x) == 'MemberAccess' and _member(x) in ('add', 'plus', 'safeAdd') for x in _walk(rhs))
                                                          or any(get_type(x) == 'FunctionCall' and get_type(_expr_of_call(x)) == 'Identifier' and _name(_expr_of_call(x)) in ('safeAdd', 'add') for x in _walk(rhs))))
                        if SUPPLY.match(nm) and up:
                            ev.append(('supply_up', nm, tset(rhs)))
                        ev.append(('gwrite_t', nm, tset(rhs)))
                    taint[nm] = tset(rhs) | (taint.get(nm, set()) if op != '=' else set())
                elif get_type(lhs) == 'MemberAccess':
                    # G87 (HPAY `configuration.stakingToken = ERC20(_addr)`): a member of a state struct, written
                    # G87b: only a PURE member chain (cfg.token, cfg.a.b) - through an index it is a per-key ledger slot
                    # (addressToTrainer[msg.sender].currArea, lockedToken[id].withdrawalAddress), not configuration
                    r = lhs
                    while get_type(r) == 'MemberAccess':
                        r = _base_of_member(r)
                    if get_type(r) == 'Identifier' and _name(r) in alias:
                        ev.append(('credit', alias[_name(r)], tset(rhs)))    # G96: `b.principal = x` writes supplyBalances
                    elif get_type(r) == 'Identifier' and _name(r) in sv:
                        ev.append(('gwrite_t', _name(r), tset(rhs)))
                    elif get_type(r) == 'IndexAccess':
                        # G90: `accountBorrows[borrower].principal = ..` - a member of a ledger slot: a keyed write (credit),
                        # which G87b's pure-chain rule had left with no event at all
                        b2, k2 = _index_base_and_key(r)
                        if b2 is not None:
                            kt2 = tset(k2) if k2 is not None else set()
                            if 'SENDER' in kt2:
                                ev.append(('entitled',))
                            ev.append(('credit', b2, kt2))
                return
            if t == 'FunctionCall':
                for ch in get_children(n):
                    visit(ch, d + 1)
                here[0] = _src_start(n)
                # G90b: a token transfer ENCODED for a low-level call (OpenZeppelin SafeERC20 internals, Compound-fork
                # doTransferOut: _callOptionalReturn(abi.encodeWithSelector(T.transfer.selector, to, amount)))
                _ee = _expr_of_call(n)
                if get_type(_ee) == 'MemberAccess' and get_type(_base_of_member(_ee)) == 'Identifier' and _name(_base_of_member(_ee)) == 'abi':
                    _ea = _args_of_call(n); _sel = None
                    if _member(_ee) == 'encodeWithSelector' and _ea and get_type(_ea[0]) == 'MemberAccess' and _member(_ea[0]) == 'selector':
                        _sel = _member(_base_of_member(_ea[0])) if get_type(_base_of_member(_ea[0])) == 'MemberAccess' else None
                    elif _member(_ee) == 'encodeWithSignature' and _ea and get_type(_ea[0]) == 'Literal':
                        _sel = str(get_attr(_ea[0], 'value') or '').split('(')[0]
                    elif _member(_ee) == 'encodeCall' and _ea and get_type(_ea[0]) == 'MemberAccess':
                        _sel = _member(_ea[0])
                    _ri = {'transfer': 1, 'safeTransfer': 1, 'transferFrom': 2, 'safeTransferFrom': 2}.get(_sel or '')
                    if _ri is not None and len(_ea) > _ri:
                        ev.append(('hook_tok', 'encoded.' + _sel, tset(_ea[_ri]) | ({'SENDER'} if _is_sender(_ea[_ri]) else set())))
                mg = _min_guards(n)
                if mg:
                    # G89: a router swap / liquidity call; unprotected when a minimum is literally 0 or comes from an
                    # on-chain quote of this same transaction and not from the caller
                    weak = [x for x in mg if (get_type(x) == 'Literal' and str(get_attr(x, 'value')) == '0') or
                            ('QUOTE' in tset(x) and not any(t.startswith(('PARAM:', 'ARG:')) for t in tset(x)))]
                    if weak:
                        ev.append(('swap_unprot', _member(_expr_of_call(n)) if get_type(_expr_of_call(n)) == 'MemberAccess' else 'exact'))
                ll = _lowlevel(n)
                if ll is not None:
                    kind, tgt, data = ll
                    sel = set()
                    for x in _selector_nodes(data):
                        sel |= tset(x)
                    ev.append(('arbcall', kind, tset(_strip_cast(tgt)), sel, frozenset(_refs(_strip_cast(tgt)))))
                    if kind == 'call' and get_type(_expr_of_call(n)) in ('FunctionCallOptions', 'FunctionCall'):
                        # G88: x.call{value: v}(..) / x.call.value(v)(..) (0.4) - value sent, gas forwarded: control to x
                        st = _strip_cast(tgt)
                        ev.append(('hook', 'call.value', tset(st) | ({'SENDER'} if _is_sender(st) else set())))
                e = _expr_of_call(n)
                args = _args_of_call(n)
                fname = _name(e) if get_type(e) == 'Identifier' else ''
                if fname in ('require', 'assert') and args:
                    cond(args[0]); return
                if fname in SIG_CALLS:
                    ev.append(('auth',))
                if fname and fname not in BUILTIN and not fname[:1].isupper():
                    cn, fn = self.find_function(cname, fname)
                    if fn is not None:
                        apply_summary(cn, fn, args)
                    elif fname in HOOK_ENTRY and len(args) > HOOK_ENTRY[fname]:
                        ev.append(('hook', fname, tset(args[HOOK_ENTRY[fname]]) | ({'SENDER'} if _is_sender(args[HOOK_ENTRY[fname]]) else set())))
                    elif fname in ETH_SEND and args:
                        ev.append(('hook', fname, tset(args[0]) | ({'SENDER'} if _is_sender(args[0]) else set())))
                    return
                if get_type(e) == 'FunctionCallOptions':
                    e = e.get('expression')
                if get_type(e) != 'MemberAccess':
                    return
                mem, base = _member(e), _base_of_member(e)
                if mem in SIG_CALLS:
                    ev.append(('auth',))
                if mem == 'balanceOf' and args and (_name(_strip_cast(args[0])) == 'this' or
                                                    (get_type(args[0]) == 'Identifier' and _name(args[0]) == 'this')):
                    # G85 (ImpossibleWrappedToken deposit, OneSwap mint): minting against the contract's own balance
                    # delta is minting for tokens already received
                    ev.append(('payment',))
                if get_type(base) == 'Identifier' and _name(base) == 'super':
                    cn, fn = self.find_function(cname, mem, skip_first=True, after=info.get('_def'))
                    if fn is not None:
                        apply_summary(cn, fn, args)
                    return
                if get_type(base) == 'Identifier' and _name(base) in self.linear(cname):
                    cn, fn = self.find_function(_name(base), mem)          # G85: `AbstractToken.transfer(..)` = the base's code
                    if fn is not None:
                        apply_summary(cn, fn, args)
                    return
                # G88: control handed to a receiver
                _bt = tset(_strip_cast(base)) | ({'SENDER'} if _is_sender(_strip_cast(base)) else set())
                _fb = _field(base)
                if _fb and _fb in self.anyone_set(cname) and mem not in QUOTE and not (mem in ('transfer', 'send') and len(args) <= 1):
                    ev.append(('hook_stored', mem, _fb))        # G94: a call into an address the attacker stored earlier
                if mem in ('transferFrom', 'safeTransferFrom') and len(args) == 3 and (_is_sender(args[0]) or any(x.startswith(('PARAM:', 'ARG:')) for x in tset(args[0]))):
                    ev.append(('hook_777', mem, tset(args[0]) | ({'SENDER'} if _is_sender(args[0]) else set())))   # G94: ERC777 tokensToSend
                if mem in HOOK_SEL:
                    ev.append(('hook', mem, _bt))
                elif mem in HOOK_ENTRY and len(args) > HOOK_ENTRY[mem]:
                    ev.append(('hook', mem, tset(args[HOOK_ENTRY[mem]]) | ({'SENDER'} if _is_sender(args[HOOK_ENTRY[mem]]) else set())))
                elif mem == 'send' and len(args) == 3:            # G89b: ERC777 send(to, amount, data) -> tokensReceived
                    ev.append(('hook', 'erc777.send', tset(args[0]) | ({'SENDER'} if _is_sender(args[0]) else set())))
                elif mem in ('transfer', 'safeTransfer') and len(args) == 2 or mem in ('transferFrom', 'safeTransferFrom') and len(args) == 3:
                    # G89b: an ERC20 transfer to a receiver - control reaches it only if the token has hooks (ERC777 / 667 /
                    # AMP behind an ERC20 face: the Compound-fork borrow exploits). Kept apart from the strong hooks.
                    rcv = args[0] if len(args) == 2 else args[1]
                    ev.append(('hook_tok', mem, tset(rcv) | ({'SENDER'} if _is_sender(rcv) else set())))
                elif mem in ETH_SEND and args:
                    tgt = args[0] if (get_type(base) == 'Identifier' and _name(base) in ('TransferHelper', 'Address', 'SafeTransferLib')) or mem != 'sendValue' else base
                    ev.append(('hook', mem, tset(tgt) | ({'SENDER'} if _is_sender(tgt) else set())))
                if get_type(base) == 'Identifier' and _name(base) == 'this':
                    return
                if not (get_type(base) == 'Identifier' and _name(base) in ('abi', 'msg', 'block', 'tx', 'Math', 'SafeMath', 'SafeERC20', 'Address')):
                    _at = set()
                    for _a in args:
                        _at |= tset(_a)
                    ev.append(('xcall', mem, _at))            # G84: any external call; G87: with its arguments' taints
                if mem in VALUE_MEMBERS or SWAP.match(mem or ''):
                    rec, owner = None, 'contract'
                    if mem in ('transferFrom', 'safeTransferFrom'):
                        ft = tset(args[0]) if args else set()
                        rec = args[1] if len(args) > 1 else None
                        owner = 'caller' if 'SENDER' in ft else ('third' if any(x.startswith(('PARAM:', 'ARG:')) for x in ft) else 'contract')
                        if owner == 'caller':
                            ev.append(('payment',))
                    elif mem in ('transfer', 'safeTransfer') and len(args) >= 2:
                        rec = args[0]
                    elif mem in ('transfer', 'send', 'sendValue') and len(args) == 1:
                        rec = base
                    elif mem == 'call':
                        rec = base
                    elif SWAP.match(mem or ''):
                        rec = next((a for a in args if tset(a) & {'SENDER'} or any(x.startswith(('PARAM:', 'ARG:')) for x in tset(a))), None)
                    if owner == 'contract' and any(_is_sender(a) for a in args if a is not rec):
                        owner = 'caller'
                    if rec is not None:
                        r = _strip_cast(rec)
                        ev.append(('move', owner, tset(r) | ({'SENDER'} if _is_sender(r) else set())))
                return
            for ch in get_children(n):
                visit(ch, d + 1)

        visit(info['body'])
        # a supply increase is a mint; its account is the key of the balance credited in the same body
        if any(e[0] == 'supply_up' for e in ev):
            accts = set().union(*[e[2] for e in ev if e[0] == 'credit']) if any(e[0] == 'credit' for e in ev) else set()
            here[0] = ev.pos[next(i for i, e in enumerate(ev) if e[0] == 'supply_up')]
            ev.append(('mint', 'supply', accts))
        if '#VALUE' in _refs(info['body']):
            here[0] = _src_start(info['body'])
            ev.append(('payment',))
        return list(ev), guarded[0], list(ev.pos)

    # -------------------------------------------------------------- per function verdict
    def analyse_contract(self, cname):
        """-> {(path, line): set(defects)}: every function a `cname` instance exposes - its own and the inherited ones
        no more derived contract overrides - analysed in the context of `cname` (G85: calls resolve as the EVM resolves
        them in that instance, e.g. `_mint` to a child's `override onlyOwner`), reported where the function is defined."""
        out = {}
        gmods = self.guard_mods(cname)
        gvars = self.guard_vars(cname)
        seen = set()
        for dcn, fn in self.members(cname, 'FunctionDefinition'):
            c = self.contracts[dcn]
            info = _function_info(fn)
            sig = (info['name'], len(info['params']), info['kind'])
            if sig in seen:
                continue                                    # overridden by a more derived contract
            seen.add(sig)
            info['_def'] = dcn
            if info['body'] is None or info['kind'] == 'constructor' or (info['name'] and info['name'] == dcn):
                continue
            if info['vis'] in ('internal', 'private') or info['mut'] in ('view', 'pure', 'constant'):
                continue
            if _always_reverts(info['body']):
                continue
            params = [p for p, _t in info['params'] if p]
            srcs = {p: {'PARAM:' + p} for p in params}
            ev, inner_guard, pos = self.events_pos(cname, info, srcs)
            line_of = lambda off: c['src'].count(b'\n', 0, max(0, off)) + 1
            mod_guard = any(m in gmods or re.match(r'^only[A-Z_]', m or '') or
                            (GUARD_MOD.match(m or '') and self.find_modifier(cname, m)[1] is None) for m, _a in info['mods'])
            # G85 (Loopring `isVersioned(msg.sender)`): a modifier handed msg.sender is a check on the caller
            mod_guard = mod_guard or any(any(_is_sender(x) for a in args for x in _walk(a)) for _m, args in info['mods'])
            guarded = mod_guard or inner_guard or any(e[0] == 'auth' for e in ev)
            paid = any(e[0] == 'payment' for e in ev)
            chosen = lambda t: bool({x for x in t if x.startswith('PARAM:')}) or 'SENDER' in t
            # G85: a function whose condition - in its body, in a modifier's arguments or body, or one call deep - reads a
            # state variable it writes runs once. That is an initializer only when it is NAMED one (deployment calls it:
            # GMT `init(..) immutable(address(multiAsset))`) or the caller PAYS for the role it takes (Vesting
            # `setVesting` pulls the vested tokens from msg.sender). A one-shot that hands the role to whoever calls it
            # first for free is the NGFS backdoor (`delegateCallReserves`: !uniswapV2Dele, _uniswapV2Proxy = sender) -
            # measured: exempting every one-shot lost that real exploit.
            oneshot = bool(self._cond_reads(cname, info, ev) & self._writes(ev))
            named = bool(re.match(r'^(?:initiali[sz]e|init)\w*$', info['name'] or ''))
            initializer = (named and (oneshot or any(e[0] == 'cond' and (e[1] & self.state_vars(cname)) for e in ev))) or (oneshot and paid)
            # G85 (13 of 35 read on DAppSCAN dev): OpenZeppelin's `initializer` modifier keeps the once-only state itself
            initializer = initializer or any(INIT_MODS.match(m or '') for m, _a in info['mods'])
            # G87b (Amplify Pool `initialize(..) { _initialize(..); }`): a named initializer that hands off to an internal one
            initializer = initializer or (named and bool(re.search(r'\b_+(?:\w+_)?init\w*\s*\(', _src_text(c, fn))))
            d = set()
            at = {}                                  # defect -> line of the statement that makes it (anchor layer)
            def first(pred):
                return next((line_of(pos[i]) for i, e in enumerate(ev) if pred(e)), None)
            if not guarded and not paid and not initializer and any(e[0] == 'mint' and chosen(e[2]) for e in ev):
                d.add('DF_UNAUTH_MINT')
                at['DF_UNAUTH_MINT'] = first(lambda e: e[0] == 'mint' and chosen(e[2]))
            if not guarded and not initializer and any(e[0] == 'gwrite_t' and e[1] in gvars and chosen(e[2]) for e in ev):
                d.add('DF_GUARDVAR_WRITE')
                at['DF_GUARDVAR_WRITE'] = first(lambda e: e[0] == 'gwrite_t' and e[1] in gvars and chosen(e[2]))
            # G86 DF_ARBITRARY_CALL (CallToUnknown): the caller chooses the callee of a low-level call and either the function
            # it runs (selector / calldata) or that it runs as delegatecall, and nothing checks the callee against state
            params_set = {'PARAM:' + p for p in params}
            def validated(tgt, names):
                ps = {x[6:] for x in tgt if x.startswith('PARAM:')} | set(names)
                return any(e[0] == 'cond' and len(e) > 4 and (e[4] & ps) for e in ev)
            if not guarded:
                for i, e in enumerate(ev):
                    if e[0] == 'arbcall' and (e[2] & params_set) and not validated(e[2], e[4]) and \
                            (e[1] == 'delegatecall' or (e[3] & params_set)):
                        d.add('DF_ARBITRARY_CALL')
                        at.setdefault('DF_ARBITRARY_CALL', line_of(pos[i]))
                        break
            # G87 DF_UNGUARDED_SETTER: ACC_V10_SETTER seen across the hierarchy - an inherited state variable or a member of a
            # state struct (HPAY setToken writes `configuration.stakingToken`, declared in a base in another file)
            addr_params = {'PARAM:' + p for p, t in info['params'] if p and not _ELEMENTARY.match((t or '').strip())}
            if not guarded and not initializer and not paid and 'DF_GUARDVAR_WRITE' not in d and SETTER_NAME.match(info['name'] or ''):
                for i, e in enumerate(ev):
                    if e[0] == 'gwrite_t' and (e[2] & addr_params):   # G87b: an ADDRESS (token / oracle / router) set by anyone
                        d.add('DF_UNGUARDED_SETTER'); at.setdefault('DF_UNGUARDED_SETTER', line_of(pos[i])); break
            # G87 DF_ACT_FOR_PARAM (Bazaar exitPool(poolId, sender, recipient, ..)): an identity parameter is handed to an
            # external call as the account acted for, the contract's funds go to ANOTHER caller-chosen recipient, and nothing
            # ties that identity to the caller (sender comparison) or to an approval / allowance / relayer
            body_refs = _refs(info['body']) | {m for m, _a in info['mods']}
            if not guarded and not any(ALLOW_VOCAB.search(x or '') for x in body_refs):
                for p in [p for p, t in info['params'] if p and IDENT_PARAM.match(p) and 'address' in (t or '')]:
                    tag = 'PARAM:' + p
                    handed = any(e[0] == 'xcall' and tag in e[2] for e in ev)
                    tied = any(e[0] == 'cond' and p in e[3] for e in ev)
                    out_i = next((i for i, e in enumerate(ev) if e[0] == 'move' and e[1] == 'contract' and
                                  ((e[2] & params_set) - {tag} or 'SENDER' in e[2])), None)
                    if handed and not tied and out_i is not None:
                        d.add('DF_ACT_FOR_PARAM'); at.setdefault('DF_ACT_FOR_PARAM', line_of(pos[out_i])); break
            # G89 DF_SANDWICHABLE_SWAP (TOD): an untrusted caller can trigger a swap / liquidity move whose minimum is 0 or
            # computed from a same-transaction on-chain quote - a sandwich sets the price around it
            if not guarded:
                for i, e in enumerate(ev):
                    if e[0] == 'swap_unprot':
                        d.add('DF_SANDWICHABLE_SWAP'); at.setdefault('DF_SANDWICHABLE_SWAP', line_of(pos[i])); break
            # G88 DF_REENTRANT_HOOK (Reentrancy): control handed to the caller or a caller-chosen receiver (ETH with gas, an
            # ERC721 / ERC1155 / ERC777 receiver hook), then state written, no lock, callable by an untrusted caller
            locked = any(LOCK_MOD.match(m or '') for m, _a in info['mods']) or any(e[0] == 'lock' for e in ev)   # G90: a callee's lock too
            if not guarded and not locked:
                for i, e in enumerate(ev):
                    if e[0] == 'hook' and e[1] not in FLASH_SEL and ('SENDER' in e[2] or (e[2] & params_set)):
                        # G88b: the state written AFTER the hook must have been READ before it - the re-entrant call acts on
                        # that stale value (Securify's read-before / write-after); IzubrToken zeroes the caller's slot first and
                        # only updates totalSupply after: re-entry gains nothing
                        # arguments of the hook call itself (the value sent) are evaluated before control leaves: read up to its END
                        end = pos[i]
                        for x in _walk(info['body']):
                            if get_type(x) == 'FunctionCall' and _src_start(x) == pos[i]:
                                try:
                                    end = max(end, pos[i] + int(str(x.get('src', '0:0')).split(':')[1]))
                                except (ValueError, IndexError):
                                    pass
                        read_before = {_name(x) for x in _walk(info['body']) if get_type(x) == 'Identifier' and _src_start(x) < end}
                        read_before |= {x[1] for x in ev[:i] if x[0] == 'sread'}          # G90: reads inside callees, in order
                        written_after = {x[1] for x in ev[i + 1:] if x[0] in ('gwrite_t', 'credit', 'debit', 'supply_up') and isinstance(x[1], str)}
                        if written_after & read_before:
                            d.add('DF_REENTRANT_HOOK'); at.setdefault('DF_REENTRANT_HOOK', line_of(pos[i])); break
            # G89b DF_REENTRANT_TOKEN: as DF_REENTRANT_HOOK, the control transfer being an ERC20 transfer to the caller /
            # a caller-chosen receiver (reentrant only through a hook-bearing token) - measured apart
            if not guarded and not locked and 'DF_REENTRANT_HOOK' not in d:
                for i, e in enumerate(ev):
                    if e[0] == 'hook_tok' and ('SENDER' in e[2] or (e[2] & params_set)):
                        end = pos[i]
                        rb = {_name(x) for x in _walk(info['body']) if get_type(x) == 'Identifier' and _src_start(x) < end}
                        rb |= {x[1] for x in ev[:i] if x[0] == 'sread'}
                        wa = {x[1] for x in ev[i + 1:] if x[0] in ('gwrite_t', 'credit', 'debit', 'supply_up') and isinstance(x[1], str)}
                        if wa & rb:
                            d.add('DF_REENTRANT_TOKEN'); at.setdefault('DF_REENTRANT_TOKEN', line_of(pos[i])); break
            # G91 DF_REENTRANT_CHOSEN (caller-chosen callee) and the ERC777 sender hook were measured and REMOVED: no
            # real-exploit gain (v2b 8 -> 8), broad form +1085 Salzano / +221 cve anchors - ROOTCAUSE_LEDGER G91
            # G94 DF_REENTRANT_STORED / DF_ERC777_SENDER: as the hook tier, the control transfer being a call into an address
            # the attacker stored earlier, or an ERC777 tokensToSend on the caller-chosen `from`
            if not guarded and not locked and 'DF_REENTRANT_HOOK' not in d:
                # G94: DF_REENTRANT_STORED (call into an address an unguarded setter stored) measured and REMOVED - system lift 1.2,
                # +466 Salzano / +51 cve anchors; the stored-field events stay unused
                for kind, pid in (('hook_777', 'DF_ERC777_SENDER'),):
                    for i, e in enumerate(ev):
                        if e[0] != kind or (kind == 'hook_777' and not ('SENDER' in e[2] or (e[2] & params_set))):
                            continue
                        rb = {_name(x) for x in _walk(info['body']) if get_type(x) == 'Identifier' and _src_start(x) < pos[i]}
                        rb |= {x[1] for x in ev[:i] if x[0] == 'sread'}
                        wa = {x[1] for x in ev[i + 1:] if x[0] in ('gwrite_t', 'credit', 'debit', 'supply_up') and isinstance(x[1], str)}
                        if wa & rb:
                            d.add(pid); at.setdefault(pid, line_of(pos[i])); break
            # G95 DF_FLASH_UNLOCKED: an unlocked function calls a flash / swap callback on a caller-chosen receiver while another
            # unlocked public function of the hierarchy accounts against address(this)'s balance (Peapods / Barley: bond()
            # inside flash()'s callback mints against a balance that is lent out)
            if not guarded and not locked:
                for i, e in enumerate(ev):
                    if e[0] == 'hook' and e[1] in FLASH_SEL \
                            and ('SENDER' in e[2] or (e[2] & params_set)) and (self.balance_accounting_unlocked(cname) - {info['name']}):
                        d.add('DF_FLASH_UNLOCKED'); at.setdefault('DF_FLASH_UNLOCKED', line_of(pos[i])); break
            # G90 DF_STALE_EXPOSED: the function IS locked, hands control to the caller (strong hook or an ERC20 transfer),
            # then writes state it read before - and that state is readable from outside the lock (public variable, a view,
            # an unlocked function): another market / the comptroller / a read-only caller acts on the stale value
            if not guarded and locked:
                for i, e in enumerate(ev):
                    if e[0] in ('hook', 'hook_tok') and not (e[0] == 'hook' and e[1] in FLASH_SEL) and ('SENDER' in e[2] or (e[2] & params_set)):
                        rb = {_name(x) for x in _walk(info['body']) if get_type(x) == 'Identifier' and _src_start(x) < pos[i]}
                        rb |= {x[1] for x in ev[:i] if x[0] == 'sread'}
                        wa = {x[1] for x in ev[i + 1:] if x[0] in ('gwrite_t', 'credit', 'debit', 'supply_up') and isinstance(x[1], str)}
                        if (wa & rb) & self.exposed_reads(cname):
                            d.add('DF_STALE_EXPOSED'); at.setdefault('DF_STALE_EXPOSED', line_of(pos[i])); break
            if CALLBACK.match(info['name'] or ''):
                acts = any(e[0] in ('move', 'credit', 'debit', 'gwrite_t', 'mint', 'xcall') for e in ev)
                init_param = [p for p in params if re.match(r'^_?(?:initiator|sender|_sender|origin)$', p)]
                checks_init = any(e[0] == 'cond' and (set(init_param) & e[1]) for e in ev)
                checks_flag = any(e[0] == 'cond' and ((e[1] - e[3]) & self.state_vars(cname)) for e in ev)
                if acts and not checks_init and not checks_flag:
                    d.add('DF_UNVALIDATED_CALLBACK')
                    at['DF_UNVALIDATED_CALLBACK'] = first(lambda e: e[0] in ('move', 'credit', 'debit', 'gwrite_t', 'mint', 'xcall'))
            # DF_UNAUTH_PAYOUT stays G83's intra-procedural detector (ctx_dataflow_acc): its exemptions were refined
            # over three rounds of reading FPs and are not re-implemented here.
            if d:
                key = (c['path'], line_of(_src_start(fn)))
                out[key] = d
                self.anchor_at.setdefault(key, {}).update({k: v for k, v in at.items() if v})
        return out

    def _cond_reads(self, cname, info, ev):
        sv = self.state_vars(cname)
        r = set().union(*[e[1] for e in ev if e[0] == 'cond']) if any(e[0] == 'cond' for e in ev) else set()
        for m, args in info['mods']:
            nodes = list(args)
            _c, md = self.find_modifier(cname, m)
            if md is not None and not self._checks_sender(cname, md, 0):
                nodes.append(md)
            for a in nodes:
                r |= _refs(a)
                for x in _walk(a):
                    if get_type(x) == 'FunctionCall' and get_type(_expr_of_call(x)) == 'Identifier':
                        _c2, fn = self.find_function(cname, _name(_expr_of_call(x)))
                        if fn is not None and _function_info(fn)['body'] is not None:
                            r |= _refs(_function_info(fn)['body'])
        return r & sv

    @staticmethod
    def _writes(ev):
        return {e[1] for e in ev if e[0] == 'gwrite_t'}           # plain state variables, not a ledger slot

    def find_modifier(self, cname, mname):
        for cn, m in self.members(cname, 'ModifierDefinition'):
            if _name(m) == mname:
                return cn, m
        return None, None

    @lru_cache(maxsize=None)
    def anyone_set(self, cname):
        """G94: storage fields an unguarded public function assigns from one of its parameters - a later call into the
        address stored there calls a contract the attacker chose in an earlier transaction (SpankChain createChannel)."""
        sv = self.state_vars(cname); gm = self.guard_mods(cname); out = set()
        for _cn, fn in self.members(cname, 'FunctionDefinition'):
            fi = _function_info(fn)
            if fi['body'] is None or fi['vis'] in ('internal', 'private') or fi['kind'] == 'constructor':
                continue
            if any(m in gm or re.match(r'^only[A-Z_]', m or '') or INIT_MODS.match(m or '') for m, _a in fi['mods']):
                continue
            params = {p for p, _t in fi['params'] if p}
            for x in _walk(fi['body']):
                if get_type(x) == 'Assignment':
                    lhs = x.get('leftHandSide') if not is_old_format(x) else get_children(x)[0]
                    rhs = x.get('rightHandSide') if not is_old_format(x) else get_children(x)[1]
                    f = _field(lhs)
                    if f and f[0] in sv and (_refs(rhs) & params) and get_type(_strip_cast(rhs)) == 'Identifier':
                        out.add(f)
        return frozenset(out)

    @lru_cache(maxsize=None)
    def exposed_reads(self, cname):
        """G90: state variables an OUTSIDER can read while a call is in flight - public state variables, and whatever a
        public / external view function, or an unlocked public state-changing function, reads (through internal callees,
        depth <= 3). Vocabulary: Pessimistic slitherin `pess-readonly-reentrancy`."""
        sv = self.state_vars(cname)
        out = set()
        for _cn, v in self.members(cname, 'VariableDeclaration'):
            vis = v.get('visibility') if not is_old_format(v) else (v.get('attributes') or {}).get('visibility')
            if vis == 'public':
                out.add(_name(v))
        seen = set()

        def reads(fn, depth):
            if fn is None or id(fn) in seen or depth > 3:
                return set()
            seen.add(id(fn))
            body = _function_info(fn)['body']
            if body is None:
                return set()
            r = {_name(x) for x in _walk(body) if get_type(x) == 'Identifier'} & sv
            for x in _walk(body):
                if get_type(x) == 'FunctionCall' and get_type(_expr_of_call(x)) == 'Identifier':
                    _c, f2 = self.find_function(cname, _name(_expr_of_call(x)))
                    r |= reads(f2, depth + 1)
            return r
        for _cn, fn in self.members(cname, 'FunctionDefinition'):
            fi = _function_info(fn)
            if fi['vis'] in ('internal', 'private') or fi['body'] is None:
                continue
            if fi['mut'] in ('view', 'pure', 'constant') or not any(LOCK_MOD.match(m or '') for m, _a in fi['mods']):
                seen.clear()
                out |= reads(fn, 0)
        return frozenset(out)

    @lru_cache(maxsize=None)
    def readonly_price(self, cname):
        """G93 DF_READONLY_PRICE -> {(path, fn line): stmt line}: a public / external function (views included - the price
        is usually read in an oracle's view) calls a read-only-reentrancy-prone pool view on another contract, and no
        RO_GUARD call appears anywhere in the hierarchy."""
        called = set()
        for _cn, fn in self.members(cname, 'FunctionDefinition'):
            body = _function_info(fn)['body']
            for x in _walk(body) if body is not None else []:
                if get_type(x) == 'FunctionCall':
                    e = _expr_of_call(x)
                    called.add(_member(e) if get_type(e) == 'MemberAccess' else _name(e) if get_type(e) == 'Identifier' else '')
        if called & RO_GUARD:
            return {}
        out = {}
        seen = set()
        for dcn, fn in self.members(cname, 'FunctionDefinition'):
            fi = _function_info(fn)
            sig = (fi['name'], len(fi['params']))
            if sig in seen or fi['body'] is None or fi['vis'] in ('internal', 'private'):
                continue
            seen.add(sig)
            c = self.contracts[dcn]
            for x in _walk(fi['body']):
                if get_type(x) == 'FunctionCall' and get_type(_expr_of_call(x)) == 'MemberAccess' and _member(_expr_of_call(x)) in RO_VIEWS \
                        and len(_args_of_call(x)) == RO_VIEWS[_member(_expr_of_call(x))]:
                    b = _base_of_member(_expr_of_call(x))
                    if get_type(b) == 'Identifier' and _name(b) == 'this':
                        continue
                    lo = lambda off: c['src'].count(b'\n', 0, max(0, off)) + 1
                    out[(c['path'], lo(_src_start(fn)))] = lo(_src_start(x))
                    break
        return out

    @lru_cache(maxsize=None)
    def balance_accounting_unlocked(self, cname):
        """G95: public state-changing functions WITHOUT a lock that price / mint against address(this)'s balance."""
        out = set()
        for _cn, fn in self.members(cname, 'FunctionDefinition'):
            fi = _function_info(fn)
            if fi['body'] is None or fi['vis'] in ('internal', 'private') or fi['mut'] in ('view', 'pure', 'constant'):
                continue
            if any(LOCK_MOD.match(m or '') for m, _a in fi['mods']):
                continue
            for x in _walk(fi['body']):
                if get_type(x) == 'FunctionCall' and get_type(_expr_of_call(x)) == 'MemberAccess' and _member(_expr_of_call(x)) == 'balanceOf':
                    a = _args_of_call(x)
                    if a and (_name(_strip_cast(a[0])) == 'this' or (get_type(a[0]) == 'Identifier' and _name(a[0]) == 'this')):
                        out.add(fi['name']); break
        return frozenset(out)

    def analyse(self):
        """G85: in the context of the project's LEAF contracts - those no other contract of the project inherits, i.e.
        what gets deployed. A base is analysed through its children (a contract that is inherited is not deployed alone
        in the project); a file analysed without its children has its own contracts as leaves."""
        out = {}
        inherited = {b for cn in self.contracts for b in self.linear(cn)[1:]}
        for cname, c in self.contracts.items():
            kind = (c['node'].get('contractKind') if not is_old_format(c['node']) else (c['node'].get('attributes') or {}).get('contractKind')) or 'contract'
            if kind in ('interface', 'library') or cname in inherited:
                continue
            for k, v in self.analyse_contract(cname).items():
                out.setdefault(k, set()).update(v)
            for k, ln in self.readonly_price(cname).items():          # G93
                out.setdefault(k, set()).add('DF_READONLY_PRICE')
                self.anchor_at.setdefault(k, {})['DF_READONLY_PRICE'] = ln
        return out
