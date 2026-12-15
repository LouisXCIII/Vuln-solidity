#!/usr/bin/env python3
"""sigmine/facts_slither.py - per-function semantic FACTS from SlithIR (2026-12-09).

Why facts instead of regex: a signature learned from CVE / real attacks must describe the *mechanism* (an external call that can hand
over control, then a write to state read before it; arithmetic outside a checked scope on a value the caller controls; ...), not the
spelling. Facts are computed on SlithIR (inheritance, modifiers, internal callees and data dependency resolved by Slither), so the same
signature fires on `msg.sender.call.value(x)()` (0.4), `payable(a).call{value: x}("")` (0.8) and a `_sendEther` wrapper.

Every row = one function declared in the target file:
    {"file", "contract", "func", "sig", "ls", "le", "solc", "facts": {name: int}, "det": [slither detector ids hitting the function]}
Facts are ints (0/1 or counts) so that the miner can use them as boolean atoms or thresholds. The list with meanings is FACT_DOC.

Run (venv with slither-analyzer; .sol files are untrusted data, so run with -I):
    python -I sigmine/facts_slither.py a.sol b.sol ... --solc-dir <dir with solc-vX.Y.Z> --out facts.jsonl.gz [--jobs 8] [--detectors]
    python -I sigmine/facts_slither.py --list files.txt ...
No network, no project paths hard-coded. solc chosen from the pragma (same policy as slither_facts.py).
"""
import argparse, collections, gzip, json, os, re, sys, traceback
from concurrent.futures import ProcessPoolExecutor, as_completed

FACT_DOC = {
    # entry / context
    'entry': 'public/external (or fallback/receive), not constructor',
    'is_ctor': 'constructor', 'is_view': 'view/pure', 'payable': 'payable function', 'is_fallback': 'fallback/receive',
    'ctx_solc_ge08': 'compiled with solc >= 0.8 (checked arithmetic by default)', 'ctx_safemath': 'contract uses SafeMath-like library',
    'protected': 'Slither is_protected (msg.sender check / only* modifier) or owner-like modifier',
    'reentrancy_guard': 'nonReentrant-like modifier or manual lock (bool state read in require and written in the function)',
    'reachable_from_entry': 'function is an external entry OR is called (transitively) from one (call-graph reachability, not visibility)',
    'reent_call_untrusted': 'reent_call that is a strong vector: low-level call/delegatecall/token-hook (excludes plain ERC20 transfer/approve)',
    'swap_lock_guard': 'function sits on a lockTheSwap/inSwapAndLiquify/OZ _status set-reset lock path (reads/sets the lock var) — benign swap reentrancy guard',
    'initializer_mod': 'initializer/reinitializer/onlyInitializing modifier or require(!initialized)',
    # external interaction
    'call_lowlevel': 'low-level call (call/staticcall) in function or callee', 'call_value': 'low-level call that sends ETH',
    'delegatecall': 'delegatecall in function or callee', 'send_or_transfer': '2300-gas send/transfer',
    'call_highlevel_ext': 'high-level call to a non-view external function', 'token_hook_call': 'ERC721/1155/777 call with receiver hook',
    'reent_call': 'interaction that can hand control to an untrusted contract (low-level call, non-view high-level call, hook)',
    'call_target_param': 'external call target depends on a parameter', 'call_target_mutable_storage': 'target read from mutable storage',
    'call_data_param': 'low-level call data depends on a parameter', 'delegatecall_target_param': 'delegatecall target depends on a parameter',
    'reent_caller_token': 'a token transfer/transferFrom/safeTransfer whose TOKEN address is caller-supplied (a parameter) -> an attacker-deployed token can re-enter via its transfer hook (ERR-048, malicious-token reentrancy; local RET_V11_USER_TOKEN shape)',
    # reentrancy (CEI)
    'reent_callee_caller_controlled': 'the untrusted reent_call hands control to a CALLER-CHOSEN party: destination is a parameter, or msg.sender/tx.origin, or a token hook (ERR-045, provenance; local agent-gold)',
    'cei_violation': 'state read before a reent_call is written after it (function + internal callees)',
    'write_after_reent_call': 'any state write after a reent_call', 'cei_violation_balance': 'cei_violation on a mapping keyed by msg.sender/param',
    'xfn_reentrancy': 'cross-function (Sailfish): writes a state var after a reent_call that ANOTHER external function reads, no guard',
    'xfn_reentrancy_map': 'xfn_reentrancy where the shared var is a mapping (balance-like accounting)',
    'ro_reent_view': 'read-only reentrancy anchor: a view/pure function reads a state var that another function writes after an external call',
    # arithmetic
    'arith_unchecked': 'number of +,-,*,** outside a checked scope (pre-0.8 or unchecked{})',
    'arith_unchecked_state': 'unchecked arithmetic writing state', 'arith_unchecked_user': 'unchecked arithmetic on a parameter / msg.value',
    'arith_sub_unguarded': 'unchecked subtraction with no prior require/if mentioning its operands', 'downcast': 'explicit narrowing uint cast',
    'mul_overflow_batch': 'unchecked multiplication of a parameter with an array length (batchTransfer, CVE-2018-10299)',
    # time / randomness
    'ts_read': 'block.timestamp/now read', 'ts_in_condition': 'timestamp in require/if', 'ts_randomness': 'timestamp/blockhash/difficulty feeding keccak/% (PRNG)',
    'ts_eq_check': 'timestamp compared with ==', 'ts_compare': 'block.timestamp/now in a relational comparison (<,>,<=,>=) gating logic (SWC-116; Slither timestamp detector)', 'blockhash_read': 'blockhash/block.number/difficulty/prevrandao read',
    # return values
    'lowlevel_ret_unchecked': 'low-level call/send whose success flag is never read', 'erc20_ret_unchecked': 'ERC20 transfer/transferFrom/approve bool ignored',
    'ext_ret_unused': 'non-void external call whose return value is ignored',
    # loops / DoS
    'loop': 'function has a loop', 'ext_call_in_loop': 'external call or ETH transfer inside a loop (incl. callee)',
    'loop_over_state_array': 'loop bound reads length of a state array', 'loop_over_growable_array': 'that array can be pushed by an unprotected function (MadMax)',
    'clear_growable_array': 'reassign a growable storage array to new T[] (O(n) clear of an unboundedly-grown array, SWC-128 GovernMental)',
    'push_payment_require': 'transfer, or require(success) of a call, to an address from storage (one failing receiver blocks all)',
    'strict_balance_eq': 'this.balance compared with ==/!=', 'state_array_push_unprotected': 'unprotected push to a state array',
    'state_array_grows_in_loop': 'storage array grown (push/length++) inside a loop — unbounded growth (SWC-128/MadMax)',
    'loop_bound_user': 'loop bound is a parameter or msg.* (attacker-controlled iteration count, eTainter)',
    'gasleft_guard': 'a gasleft()/msg.gas check in a condition bounds the loop (eTainter exclusion — not a gas-DoS)',
    # access control
    'writes_acvar': 'writes a state var used in msg.sender checks elsewhere (AChecker access-control var)',
    'guard_var_unguarded_writable': 'function is guarded but its access-control var is writable by an unprotected function (Ethainter)',
    'writes_owner_like': 'writes owner/admin/governance/minter/operator-like var', 'selfdestruct': 'selfdestruct/suicide reachable',
    'transferfrom_from_param': 'transferFrom(from=parameter, ...) where from is not msg.sender (OSPREY)',
    'send_eth_to_param': 'ETH sent to an address taken from a parameter', 'mint_like': 'writes totalSupply and a balance mapping',
    'tx_origin_auth': 'tx.origin in a condition (not tx.origin == msg.sender)', 'init_named': 'function named init*/initialize*',
    # TOD / DeFi ordering
    'swap_call': 'call to a swap/addLiquidity/removeLiquidity-like function', 'slippage_zero': 'swap with a literal 0 min-amount argument',
    'deadline_now': 'router call whose deadline arg is block.timestamp', 'spot_price_read': 'getReserves()/balanceOf(this)/slot0 used',
    'spot_price_manipulable': 'reads a price/amount from IN-BLOCK-MANIPULABLE on-chain state (getReserves/slot0/balanceOf(this)) -- an attacker can move it with a flash loan; excludes oracle reads (latestAnswer/getPrice) (ERR-046, TOD provenance)',
    'reward_by_param_hash': 'keccak/sha of a function parameter in a require/if (guess-the-preimage reward, front-runnable, SWC-114)',
    'erc20_approve_race': 'approve() overwriting allowance without zero-first check',
    'eth_amount_from_state_written_elsewhere': 'ETH amount/receiver depends on state another unprotected public function writes (Securify TODAmount/Receiver)',
}
HOOK_FNS = {'safeTransferFrom', 'safeBatchTransferFrom', '_safeMint', '_safeTransfer', 'safeMint', 'send', 'operatorSend', '_mint1155', 'onERC721Received'}
SWAP_RX = re.compile(r'^(swap\w*|addLiquidity\w*|removeLiquidity\w*|exactInput\w*|exactOutput\w*)$')
OWNER_RX = re.compile(r'(owner|admin|governance|gov|minter|operator|guardian|manager|controller|authority|implementation|treasury|signer)', re.I)
GUARD_RX = re.compile(r'(nonreentrant|noreentran|reentrancyguard|lock|mutex|guard)', re.I)
INIT_MOD_RX = re.compile(r'(initializer|reinitializer|onlyinitializing)', re.I)
PROT_MOD_RX = re.compile(r'^(only|auth|requires?auth|isowner|ownerOnly|admin)', re.I)


def _versions(solc_dir):
    out = []
    for f in os.listdir(solc_dir):
        m = re.fullmatch(r'solc-v?(\d+)\.(\d+)\.(\d+)', f)
        if m: out.append(tuple(int(x) for x in m.groups()))
    return sorted(out)


def pick_solc(src, avail):
    """Highest available version allowed by the pragma, then a fallback ladder."""
    m = re.search(r'pragma\s+solidity\s*([^;]*);', src); spec = m.group(1) if m else ''
    def ok(v):
        for op, a, b, c in re.findall(r'(\^|~|>=|<=|>|<|=)?\s*(\d+)\.(\d+)(?:\.(\d+))?', spec):
            w = (int(a), int(b), int(c or 0)); op = op or '='
            if op == '^' and not (v >= w and v[:2] == w[:2] if w[0] == 0 else v[0] == w[0] and v >= w): return False
            if op == '~' and not (v >= w and v[:2] == w[:2]): return False
            if op == '>=' and not v >= w: return False
            if op == '>' and not v > w: return False
            if op == '<=' and not v <= w: return False
            if op == '<' and not v < w: return False
            if op == '=' and v != w: return False
        return True
    good = [v for v in avail if ok(v)]
    return ([max(good)] if good else []) + [v for v in reversed(avail) if v not in good][:3]


# ---------------------------------------------------------------------------------------------------------------- helpers on SlithIR
def _ops():
    from slither.slithir import operations as O
    return O


def _callees(f, depth=3, seen=None):
    """f plus internal callees up to depth (modifiers included)."""
    seen = seen if seen is not None else set()
    if f is None or id(f) in seen or depth < 0: return []
    seen.add(id(f)); out = [f]
    for g in list(getattr(f, 'internal_calls', []) or []) + list(getattr(f, 'modifiers', []) or []):
        g = getattr(g, 'function', g)          # slither >=0.10 wraps InternalCall in a call object
        if hasattr(g, 'nodes'): out += _callees(g, depth - 1, seen)
    return out


def _irs(node):
    try: return list(node.irs)
    except Exception: return []


def _is_param_dep(var, f):
    from slither.analyses.data_dependency.data_dependency import is_dependent
    try:
        return any(is_dependent(var, p, f) for p in f.parameters) or var in f.parameters
    except Exception: return False


def _reach(start_nodes):
    seen, st = set(), list(start_nodes)
    while st:
        n = st.pop()
        if id(n) in seen: continue
        seen.add(id(n)); st += list(n.sons)
    return seen


def _back(node):
    seen, st = set(), list(node.fathers)
    while st:
        n = st.pop()
        if id(n) in seen: continue
        seen.add(id(n)); st += list(n.fathers)
    return seen


class _Ctx:
    """Contract-level facts shared by its functions."""
    def __init__(self, contract):
        O = _ops(); self.c = contract
        self.acvars, self.pushable = set(), set(); self.unprot_writers = {}; self.tainted_acvars = set()
        # Sailfish-style cross-function reentrancy support: which externally-reachable functions READ each state var, so a function that
        # writes a var AFTER an external call can be matched to a sibling function that reads that var (a stale read elsewhere).
        self.readers = collections.defaultdict(set); self.ext_funcs = set(); self.post_call_any = set()
        self.reachable = set()        # full_names of functions that are an entry OR are called (transitively) from one
        for f in contract.functions:
            if f.is_constructor or f.visibility not in ('public', 'external'): continue
            self.ext_funcs.add(f.full_name)
            try:
                for v in f.all_state_variables_read(): self.readers[v.name].add(f.full_name)
            except Exception: pass
            for g in _callees(f):     # _callees includes f itself + internal callees up to depth 3 + modifiers
                try: self.reachable.add(g.full_name)
                except Exception: pass
        # ERR-002: set-reset lock vars (lockTheSwap / inSwapAndLiquify / OZ _status idiom). A modifier that writes a bool/_status-like
        # state var around its placeholder is a manual reentrancy lock; functions that READ that var sit on the guarded path.
        self.lock_vars = set()
        LOCKNAME = re.compile(r'(lock|inswap|swapandliquify|_status|_entered|notentered|mutex|reentr)', re.I)
        for m in contract.modifiers:
            wc = collections.Counter(v.name for n in m.nodes for v in n.state_variables_written)
            for v in m.state_variables_written:
                nm = v.name or ''
                # genuine set-reset lock: same var written >=2x in the modifier (true then false around `_`), or a lock-named var
                if (str(getattr(v, 'type', '')) == 'bool' and wc[nm] >= 2) or LOCKNAME.search(nm):
                    self.lock_vars.add(nm)
        # ERR-029 (AChecker ICSE'23 / Ethainter PLDI'20): an access-control check is an
        # IDENTITY test of msg.sender/tx.origin against a stored authority (msg.sender == owner),
        # or a bare bool-membership guard (require(isOwner[msg.sender])). A relational MAGNITUDE
        # test (balances[msg.sender] >= amount, games[msg.sender].x == 0) is a sufficiency/
        # per-user-state check, NOT authorization -- counting its vars as access-control vars
        # made SIG_AC_ACVAR_WRITE fire on ~1/3 of all ERC20/game contracts (measured FP).
        IDENT_RX = re.compile(r'(msg\.sender|tx\.origin)\s*[=!]=|[=!]=\s*(msg\.sender|tx\.origin)')
        REL_RX = re.compile(r'[<>]')
        for f in contract.functions + contract.modifiers:
            for n in f.nodes:
                sv = {v.name for v in n.solidity_variables_read}
                if not (('msg.sender' in sv or 'tx.origin' in sv) and (n.contains_require_or_assert() or n.is_conditional())):
                    continue
                expr = str(n.expression or '')
                ident = bool(IDENT_RX.search(expr))
                # bare membership: no relational / identity / arithmetic operator at all ->
                # e.g. require(isOwner[msg.sender]) / require(whitelist[msg.sender])
                bare = not (REL_RX.search(expr) or '==' in expr or '!=' in expr
                            or any(op in expr for op in ('+', '-', '*', '/')))
                for v in n.state_variables_read:
                    t = str(getattr(v, 'type', '') or '')
                    # identity path keeps only a scalar authority address (msg.sender == owner);
                    # a per-participant collection (msg.sender == contestants[i].addr, type
                    # address[]/mapping) is membership data, not an authority.
                    if ident and t == 'address':
                        self.acvars.add(v.name)
                    # bare-membership path keeps only a bool flag / mapping(...=>bool) allowlist.
                    elif bare and 'bool' in t:
                        self.acvars.add(v.name)
        for f in contract.functions:
            if f.is_constructor or f.visibility not in ('public', 'external'): continue
            if _protected(f): continue
            for v in f.all_state_variables_written(): self.unprot_writers.setdefault(v.name, set()).add(f.full_name)
            for g in _callees(f):
                for n in g.nodes:
                    for ir in _irs(n):
                        if isinstance(ir, O.InternalCall) and getattr(ir.function, 'name', '') == 'push' or \
                           type(ir).__name__ == 'Push' or (isinstance(ir, O.SolidityCall) and 'push' in str(ir.function)):
                            pass
                    if '.push(' in str(n.expression or ''):
                        self.pushable |= {v.name for v in n.state_variables_written}
        # ERR-010 (Ethainter composite tainting): an access-control var that is itself written by an unprotected entry function — the guard
        # that reads it can be defeated (set yourself as owner, then pass the check). `init*`/`initialize*` writers excluded (legit setup).
        for v, writers in self.unprot_writers.items():
            if v in self.acvars and any(not re.match(r'(_?init|initialize)', w, re.I) for w in writers):
                self.tainted_acvars.add(v)


def _protected(f):
    try:
        if f.is_protected(): return True
    except Exception: pass
    return any(PROT_MOD_RX.search(m.name or '') for m in f.modifiers)


def function_facts(f, ctx, solc_v, safemath):
    O = _ops(); F = {k: 0 for k in FACT_DOC}
    name = f.name or ''
    F['is_ctor'] = int(bool(f.is_constructor)); F['is_view'] = int(bool(f.view or f.pure)); F['payable'] = int(bool(f.payable))
    F['is_fallback'] = int(name in ('fallback', 'receive') or f.is_fallback or f.is_receive)
    F['entry'] = int((f.visibility in ('public', 'external') or F['is_fallback']) and not F['is_ctor'])
    F['ctx_solc_ge08'] = int(solc_v >= (0, 8, 0)); F['ctx_safemath'] = int(safemath)
    F['protected'] = int(_protected(f))
    mods = [m.name or '' for m in f.modifiers]
    F['initializer_mod'] = int(any(INIT_MOD_RX.search(m) for m in mods) or bool(re.search(r'require\s*\(\s*!\s*_?initiali[sz]ed', f.source_mapping.content or '' if hasattr(f.source_mapping, 'content') else '')))
    F['init_named'] = int(bool(re.match(r'_?init', name, re.I)))
    lock = any(GUARD_RX.search(m) for m in mods)
    if not lock:   # manual lock: bool state var read in a require and written in this function
        req_bools = {v.name for n in f.nodes if n.contains_require_or_assert() for v in n.state_variables_read if str(v.type) == 'bool'}
        lock = bool(req_bools & {v.name for v in f.state_variables_written})
    F['reentrancy_guard'] = int(lock)
    # ERR-002: lockTheSwap / inSwapAndLiquify / OZ _status set-reset lock on the swap path, as a SEPARATE fact (not folded into
    # reentrancy_guard: on SCRUBD folding it in cost a true positive — a lock that is bypassable cross-contract). Exposed for the miner/model.
    if ctx.lock_vars:
        read_in_cond = {v.name for n in f.nodes if (n.is_conditional() or n.contains_require_or_assert()) for v in n.state_variables_read}
        mod_writes = {v.name for m in f.modifiers for v in getattr(m, 'state_variables_written', [])}
        F['swap_lock_guard'] = int(bool((read_in_cond | mod_writes) & ctx.lock_vars))
    F['reachable_from_entry'] = int(F['entry'] or f.full_name in ctx.reachable)
    # ERR-010: this function IS guarded, but its guard reads an access-control var an unprotected function can overwrite (Ethainter)
    if F['protected'] and ctx.tainted_acvars:
        gvars = set()
        for n in list(f.nodes) + [mn for m in f.modifiers for mn in getattr(m, 'nodes', [])]:
            sv = {v.name for v in n.solidity_variables_read}
            if ('msg.sender' in sv or 'tx.origin' in sv) and (n.contains_require_or_assert() or n.is_conditional()):
                gvars |= {v.name for v in n.state_variables_read}
        F['guard_var_unguarded_writable'] = int(bool(gvars & ctx.tainted_acvars))

    fns = _callees(f)
    all_nodes = [(g, n) for g in fns for n in g.nodes]
    # ---------------- external interactions, per node of f (callee interactions are attributed to the call-site node)
    def node_calls(n, depth=2):
        out = []
        for ir in _irs(n):
            if isinstance(ir, O.LowLevelCall): out.append(('ll', ir))
            elif isinstance(ir, (O.Send, O.Transfer)): out.append(('st', ir))
            elif isinstance(ir, O.HighLevelCall) and not isinstance(ir, O.LibraryCall): out.append(('hl', ir))
            elif isinstance(ir, O.InternalCall) and getattr(ir.function, 'name', '') in HOOK_FNS: out.append(('hook', ir))
            elif isinstance(ir, O.InternalCall) and depth > 0 and hasattr(ir.function, 'nodes'):
                for m in ir.function.nodes: out += [(k, x) for k, x in node_calls(m, depth - 1)]
        return out

    def reentrant(kind, ir):
        if kind in ('ll', 'hook'): return getattr(ir, 'function_name', '') != 'staticcall'
        if kind == 'hl':
            fn = getattr(ir, 'function', None); fname = str(getattr(ir, 'function_name', '') or '')
            if getattr(fn, 'view', False) or getattr(fn, 'pure', False): return False
            dest = getattr(ir, 'destination', None)
            if getattr(dest, 'is_constant', False) or getattr(dest, 'is_immutable', False):
                return fname in HOOK_FNS
            return True
        return False

    reent_nodes, call_nodes = [], []
    for n in f.nodes:
        cs = node_calls(n)
        if cs: call_nodes.append((n, cs))
        for kind, ir in cs:
            fname = str(getattr(ir, 'function_name', '') or getattr(getattr(ir, 'function', None), 'name', '') or '')
            if kind == 'll':
                F['call_lowlevel'] += fname in ('call', 'staticcall'); F['delegatecall'] += fname == 'delegatecall'
                if getattr(ir, 'call_value', None) is not None: F['call_value'] += 1
                if getattr(ir, 'arguments', None) and any(_is_param_dep(a, f) for a in ir.arguments if hasattr(a, 'name')): F['call_data_param'] += 1
            if kind == 'st': F['send_or_transfer'] += 1
            if kind == 'hl' and reentrant(kind, ir): F['call_highlevel_ext'] += 1
            if kind == 'hook' or (kind == 'hl' and fname in HOOK_FNS): F['token_hook_call'] += 1
            dest = getattr(ir, 'destination', None)
            if dest is not None:
                if _is_param_dep(dest, f):
                    F['call_target_param'] += 1
                    if kind == 'll' and fname == 'delegatecall': F['delegatecall_target_param'] += 1
                    # ERR-048 (CAND-1b): a token transfer whose TOKEN address is caller-supplied -> the caller can
                    # pass an attacker-deployed token that re-enters in its transfer hook (SpankChain BOOTY, etc.).
                    # This is caller-controlled provenance that reent_call_untrusted excludes (it drops plain transfer).
                    if kind == 'hl' and fname in ('transfer', 'transferFrom', 'safeTransfer', 'safeTransferFrom'):
                        F['reent_caller_token'] = 1
                    if kind in ('st',) or (kind == 'll' and getattr(ir, 'call_value', None) is not None): F['send_eth_to_param'] += 1
                if hasattr(dest, 'is_constant') and type(dest).__name__ == 'StateVariable' and not (dest.is_constant or dest.is_immutable):
                    F['call_target_mutable_storage'] += 1
            if kind == 'hl' and fname == 'transferFrom' and getattr(ir, 'arguments', None):
                a0 = ir.arguments[0]
                if a0 in f.parameters or (_is_param_dep(a0, f) and 'msg.sender' not in str(a0)): F['transferfrom_from_param'] += 1
            if kind == 'hl' and SWAP_RX.match(fname):
                F['swap_call'] += 1
                args = [str(a) for a in (getattr(ir, 'arguments', None) or [])]
                if any(a == '0' for a in args[:3]): F['slippage_zero'] += 1
                if any('block.timestamp' in a or a == 'now' for a in args): F['deadline_now'] += 1
            if kind == 'hl' and fname in ('getReserves', 'slot0', 'getPrice', 'latestAnswer'): F['spot_price_read'] += 1
            # ERR-046: only reserves/slot0/balanceOf(this) are in-block MANIPULABLE (flash-loanable); an oracle
            # read (latestAnswer/getPrice) is not -- so the TOD-provenance subset excludes it.
            if kind == 'hl' and fname in ('getReserves', 'slot0'): F['spot_price_manipulable'] += 1
            if kind == 'hl' and fname == 'balanceOf' and 'this' in str(getattr(ir, 'arguments', '')):
                F['spot_price_read'] += 1; F['spot_price_manipulable'] += 1
            if reentrant(kind, ir):
                reent_nodes.append(n)
                # strong (untrusted) vector: low-level call / delegatecall / token hook; a plain ERC20 transfer/approve is not counted
                if kind in ('ll', 'hook') or (kind == 'hl' and fname not in ('transfer', 'transferFrom', 'approve', 'send')):
                    F['reent_call_untrusted'] += 1
                    # ERR-045 (local agent-gold provenance): VULN only when the caller chooses WHO receives control
                    # -- destination is a parameter, or msg.sender/tx.origin (DAO-style refund), or a token hook
                    # (control returns to a caller-supplied token/receiver). A fixed/trusted-storage callee is SAFE.
                    _dstr = str(dest if dest is not None else '')
                    if (dest is not None and _is_param_dep(dest, f)) or 'msg.sender' in _dstr or 'tx.origin' in _dstr \
                            or kind == 'hook' or fname in HOOK_FNS:
                        F['reent_callee_caller_controlled'] = 1
    F['reent_call'] = len(reent_nodes)
    F['selfdestruct'] = int(any('selfdestruct' in str(c) or 'suicide' in str(c) for g in fns for c in g.solidity_calls))

    # ---------------- CEI: state read before (incl. the call node) vs written after a reentrant call
    def writes_of(n):
        w = {v.name for v in n.state_variables_written}
        for c in n.internal_calls:
            g = getattr(c, 'function', c)
            if hasattr(g, 'all_state_variables_written'):
                try: w |= {v.name for v in g.all_state_variables_written()}
                except Exception: pass
        return w
    def reads_of(n):
        r = {v.name for v in n.state_variables_read}
        for c in n.internal_calls:
            g = getattr(c, 'function', c)
            if hasattr(g, 'all_state_variables_read'):
                try: r |= {v.name for v in g.all_state_variables_read()}
                except Exception: pass
        return r
    byid = {id(n): n for n in f.nodes}
    mod_reads = {v.name for m in f.modifiers for v in m.all_state_variables_read()}
    tvars = {v.name: v for v in f.contract.state_variables}
    post_call_vars = set()                      # state vars written AFTER a reentrant call anywhere in f (for cross-function matching)
    for n in reent_nodes:
        before = {r for i in _back(n) | {id(n)} if i in byid for r in reads_of(byid[i])} | mod_reads
        after_ids = _reach(n.sons)
        after_w = {w for i in after_ids if i in byid for w in writes_of(byid[i])}
        if after_w: F['write_after_reent_call'] += 1
        post_call_vars |= after_w; ctx.post_call_any |= after_w
        hit = before & after_w
        if hit:
            F['cei_violation'] += 1
            if any(h in tvars and str(tvars[h].type).startswith('mapping') for h in hit): F['cei_violation_balance'] += 1
    # cross-function (Sailfish hazardous access): f writes V after an external call, and a DIFFERENT externally-reachable function reads V,
    # with no reentrancy guard -> the stale read in the sibling can be exploited by re-entering f. Fires even when in-function CEI holds.
    if post_call_vars and not lock:
        xshared = {v for v in post_call_vars if (ctx.readers.get(v, set()) - {f.full_name})}
        if xshared:
            F['xfn_reentrancy'] = 1
            if any(v in tvars and str(tvars[v].type).startswith('mapping') for v in xshared): F['xfn_reentrancy_map'] = 1

    # ---------------- arithmetic, time, return values, loops
    loop_ids = {id(n) for n in f.nodes if id(n) in _reach(n.sons)}
    req_text = []
    # ERR-011: a call's success is "checked" only if its boolean is read inside a require/assert/if — following one assignment hop
    # (bool res = x.send(); ... with res never conditioned is UNCHECKED). Fixes misses where the success is stored but never tested.
    _assign_to = collections.defaultdict(list); _cond_reads = []
    for g, n in all_nodes:
        for ir in _irs(n):
            if isinstance(ir, O.Assignment) and ir.lvalue is not None and getattr(ir, 'rvalue', None) is not None:
                _assign_to[id(ir.rvalue)].append(ir.lvalue)
        if n.is_conditional() or n.contains_require_or_assert():
            for ir in _irs(n): _cond_reads.extend(getattr(ir, 'read', []) or [])
    def _checked(v, seen=None):
        seen = seen if seen is not None else set()
        if v is None or id(v) in seen: return False
        seen.add(id(v))
        if any(v is c for c in _cond_reads): return True
        return any(_checked(t, seen) for t in _assign_to.get(id(v), []))
    for g, n in all_nodes:
        expr = str(n.expression or '')
        sv = {v.name for v in n.solidity_variables_read}
        cond = n.contains_require_or_assert() or n.is_conditional()
        if cond: req_text.append(expr)
        if 'block.timestamp' in sv or 'now' in sv:
            F['ts_read'] += 1
            if cond: F['ts_in_condition'] += 1
            if cond and re.search(r'(block\.timestamp|\bnow\b)\s*[!=]=|[!=]=\s*(block\.timestamp|\bnow\b)', expr): F['ts_eq_check'] += 1
            # ERR-030 (SWC-116 / Slither `timestamp`): block.timestamp/now in a relational comparison (deadline/
            # threshold/window) that a miner can shift +-15s to cross. Co-occurrence of the ts token and a
            # relational operator in one node-expression (covers `now - start > N`, `block.timestamp >= const`
            # in a return). Not gated on require/if: the comparison itself is the proxy-for-time hazard.
            if re.search(r'[<>]', expr): F['ts_compare'] += 1
        if sv & {'block.number', 'block.difficulty', 'block.prevrandao', 'block.coinbase'} or 'blockhash' in expr: F['blockhash_read'] += 1
        if (sv & {'block.timestamp', 'now', 'block.difficulty', 'block.prevrandao', 'block.number'} or 'blockhash' in expr) and \
           re.search(r'keccak256|sha3|sha256|%', expr): F['ts_randomness'] += 1
        if 'tx.origin' in sv and cond and 'msg.sender' not in expr: F['tx_origin_auth'] += 1
        # ERR-025 (SWC-114 / TOD_008): a keccak/sha of a function PARAMETER inside a require/if -> a guess-the-preimage reward
        # ('submit the answer, get paid'); the answer sits in the mempool, so anyone can front-run the submitter. Classic
        # front-running (FindThisHash, odds_and_evens) that the DeFi-era TOD rules (slippage/deadline/approve) do not cover.
        if cond and g is f and re.search(r'keccak256|sha3|sha256', expr) and \
           any(p.name and re.search(r'\b%s\b' % re.escape(p.name), expr) for p in f.parameters):
            F['reward_by_param_hash'] = 1
        # ERR-028 (SWC-128): reassign a GROWABLE storage array to `new T[](...)`. Clearing a dynamic storage array is O(n) -
        # once an unprotected pusher has grown it past a bound, the clear/reset itself exceeds the block gas limit and is stuck
        # (GovernMental dos_address/list_dos). Not the constructor (array is empty at deploy). Anchor-tier: admin clears exist too.
        if g is f and not F['is_ctor']:
            _m = re.match(r'\s*([A-Za-z_]\w*)\s*=\s*new\s+[\w.]+\s*\[\s*\]', expr)
            if _m and _m.group(1) in ctx.pushable:
                F['clear_growable_array'] = 1
        if re.search(r'this\)?\.balance\s*[!=]=|[!=]=\s*address\(this\)\.balance', expr): F['strict_balance_eq'] += 1
        checked = F['ctx_solc_ge08'] and getattr(getattr(n, 'scope', None), 'is_checked', True)
        for ir in _irs(n):
            if isinstance(ir, O.Binary) and ir.type in (O.BinaryType.ADDITION, O.BinaryType.SUBTRACTION, O.BinaryType.MULTIPLICATION, O.BinaryType.POWER) and not checked:
                F['arith_unchecked'] += 1
                if n.state_variables_written: F['arith_unchecked_state'] += 1
                ops = [ir.variable_left, ir.variable_right]
                if any(o in f.parameters or _is_param_dep(o, f) or str(o) == 'msg.value' for o in ops): F['arith_unchecked_user'] += 1
                if ir.type == O.BinaryType.SUBTRACTION:
                    names = [re.sub(r'_\d+$', '', str(getattr(o, 'expression', None) or o)) for o in ops]
                    pre = ' '.join(req_text[:-1] if cond else req_text)
                    if not any(nm and nm in pre for nm in names): F['arith_sub_unguarded'] += 1
                if ir.type == O.BinaryType.MULTIPLICATION and not (f.view or f.pure) and (
                        ('length' in expr and (_is_param_dep(ir.variable_left, f) or _is_param_dep(ir.variable_right, f)))
                        or (_is_param_dep(ir.variable_left, f) and _is_param_dep(ir.variable_right, f))):   # ERR-012: count*value (BEC)
                    # ERR-023: exclude view/pure helpers - a `SafeMath.mul(a,b)` (pure, self-checked) is the SAFE primitive, not the
                    # exploit; the BEC overflow must drive a STATE credit (balances[to]+=value), impossible in a pure/view function.
                    F['mul_overflow_batch'] += 1
            if isinstance(ir, O.TypeConversion) and re.fullmatch(r'u?int(8|16|32|64|96|128)', str(ir.type)): F['downcast'] += 1
            if isinstance(ir, (O.LowLevelCall, O.Send)) and ir.lvalue is not None:
                if not _checked(ir.lvalue): F['lowlevel_ret_unchecked'] += 1
            if isinstance(ir, O.HighLevelCall) and not isinstance(ir, O.LibraryCall) and ir.lvalue is not None:
                if not _checked(ir.lvalue):
                    F['ext_ret_unused'] += 1
                    if str(ir.function_name) in ('transfer', 'transferFrom', 'approve'): F['erc20_ret_unchecked'] += 1
        if g is f and id(n) in loop_ids:
            F['loop'] = 1
            if any(k in ('ll', 'st', 'hl', 'hook') for k, _ in node_calls(n, depth=3)):
                F['ext_call_in_loop'] += 1
            if n.is_conditional() and '.length' in expr:
                arrs = {v.name for v in n.state_variables_read}
                if arrs: F['loop_over_state_array'] += 1
                if arrs & ctx.pushable: F['loop_over_growable_array'] += 1
            # ERR-006 (SWC-128 / MadMax / eTainter): storage array GROWN inside a loop (push, or `arr.length += / ++`) -> unbounded growth
            if n.state_variables_written and ('.push(' in expr or re.search(r'\.length\s*(\+\+|\+=|=\s*\w+\.length\s*\+)', expr)):
                F['state_array_grows_in_loop'] = 1
            # loop whose bound is a function parameter / msg.* (attacker-controlled iteration count) writing state
            if n.is_conditional() and (any(p.name and p.name in expr for p in f.parameters) or 'msg.' in expr):
                F['loop_bound_user'] = 1
        if g is f and '.push(' in expr and n.state_variables_written and not F['protected'] and F['entry']: F['state_array_push_unprotected'] = 1
        # ERR-007 (eTainter): a gasleft()/msg.gas guard — a loop that checks remaining gas and stops is bounded, not a gas-DoS
        if ('gasleft' in expr or 'msg.gas' in expr) and (n.is_conditional() or n.contains_require_or_assert()): F['gasleft_guard'] = 1
        # ERR-005: push-payment DoS (SWC-113, King-of-Ether) = a revert-on-failure payment (transfer/send, or require(call)) to a
        # THIRD-PARTY address held in storage / an array element — one failing receiver blocks everyone. A self-pay to msg.sender only
        # hurts the caller, so it is NOT counted (was the main false-positive source: withdraw/refund to msg.sender).
        for ir in _irs(n):
            # value-bearing payment only: transfer/send, or a low-level `call` carrying value in a require — NOT delegatecall/staticcall
            # and not a valueless call (a require(lib.delegatecall(...)) is not a push payment: that was a false-positive source).
            sendlike = isinstance(ir, (O.Transfer, O.Send)) or (isinstance(ir, O.LowLevelCall)
                        and str(getattr(ir, 'function_name', '')) == 'call' and getattr(ir, 'call_value', None) is not None
                        and n.contains_require_or_assert())
            d = getattr(ir, 'destination', None)
            if not sendlike or d is None: continue
            dn = str(getattr(d, 'name', '') or d)
            if 'msg.sender' in dn or 'msg.sender' in expr.split('.transfer')[0].split('.send')[0][:60]: continue  # self-pay
            pays_stored = type(d).__name__ == 'StateVariable' or re.search(r'\b\w+\[[^\]]+\]\.(transfer|send|call)', expr)
            if pays_stored:
                F['push_payment_require'] += 1; break

    # ERR-004: function-level weak-randomness — a block/time source read anywhere in f (incl. callees) plus a PRNG op (keccak/sha/%)
    # anywhere, even on a different statement (rand() returns blockhash, caller does the %). The per-line rule above missed these.
    if not F['ts_randomness'] and (F['ts_read'] or F['blockhash_read']):
        txt = ' '.join(str(n.expression or '') for g, n in all_nodes)
        # strong PRNG ops (keccak/sha/blockhash) anywhere; a bare '%' only counts together with a hash op, since modulo alone is noisy
        if re.search(r'keccak256|sha3|sha256|blockhash', txt):
            F['ts_randomness'] = 1

    # ---------------- access control / token / TOD
    written = {v.name for v in f.all_state_variables_written()}
    F['writes_acvar'] = int(bool(written & ctx.acvars))
    F['writes_owner_like'] = int(any(OWNER_RX.search(w) for w in written))
    low = {w.lower() for w in written}
    F['mint_like'] = int(any('totalsupply' in w or w == '_supply' for w in low) and any('balance' in w for w in low))
    if name == 'approve' and any('allow' in w for w in low) and not re.search(r'==\s*0|_value\s*==\s*0', ' '.join(req_text)): F['erc20_approve_race'] = 1
    for g, n in all_nodes:
        for ir in _irs(n):
            v = getattr(ir, 'call_value', None) if isinstance(ir, O.LowLevelCall) else (ir.call_value if isinstance(ir, (O.Send, O.Transfer)) else None)
            dest = getattr(ir, 'destination', None)
            for x in (v, dest):
                if x is None: continue
                from slither.analyses.data_dependency.data_dependency import is_dependent
                for sv, writers in ctx.unprot_writers.items():
                    if writers - {f.full_name}:
                        try:
                            svar = f.contract.get_state_variable_from_name(sv)
                            if svar is not None and is_dependent(x, svar, f.contract): F['eth_amount_from_state_written_elsewhere'] = 1
                        except Exception: pass
    return F


def detector_hits(sl):
    """slither detector id -> set of (contract, function full_name). Optional: only the detectors relevant to CL10."""
    from slither.detectors import all_detectors as AD
    want = {'reentrancy-eth', 'reentrancy-no-eth', 'reentrancy-benign', 'reentrancy-events', 'reentrancy-unlimited-gas', 'timestamp', 'weak-prng',
            'unchecked-send', 'unchecked-transfer', 'unchecked-lowlevel', 'unused-return', 'calls-loop', 'msg-value-loop', 'incorrect-equality',
            'costly-loop', 'controlled-delegatecall', 'delegatecall-loop', 'arbitrary-send-eth', 'arbitrary-send-erc20', 'arbitrary-send-erc20-permit',
            'suicidal', 'tx-origin', 'unprotected-upgrade', 'divide-before-multiply', 'return-bomb', 'locked-ether'}
    for name in dir(AD):
        d = getattr(AD, name)
        if isinstance(d, type) and getattr(d, 'ARGUMENT', None) in want: sl.register_detector(d)
    hits = {}
    for res in sl.run_detectors():
        for r in res or []:
            for el in r.get('elements', []):
                if el.get('type') == 'function':
                    c = el.get('type_specific_fields', {}).get('parent', {}).get('name')
                    hits.setdefault((c, el.get('type_specific_fields', {}).get('signature') or el.get('name')), set()).add(r['check'])
    return hits


def analyze_file(path, solc_dir=None, solc=None, detectors=False):
    from slither import Slither
    src = open(path, encoding='utf-8', errors='replace').read()
    cands = [solc] if solc else []
    if solc_dir: solc_dir = os.path.abspath(solc_dir); cands += [os.path.join(solc_dir, 'solc-v%d.%d.%d' % v) for v in pick_solc(src, _versions(solc_dir))]
    cands = cands or ['solc']
    err = None
    for s in cands:
        try:
            sl = Slither(path, solc=s); break
        except Exception as e:
            err = repr(e)[:300]; sl = None
    if sl is None: return dict(file=path, ok=False, error=err, rows=[])
    m = re.search(r'(\d+)\.(\d+)\.(\d+)', os.path.basename(s) if s != 'solc' else os.popen('solc --version').read())
    solc_v = tuple(int(x) for x in m.groups()) if m else (0, 0, 0)
    hits = detector_hits(sl) if detectors else {}
    rows, done = [], set()
    tgt = os.path.realpath(path)
    for c in sl.contracts:
        if c.is_interface: continue
        safemath = any(re.search(r'safemath', str(getattr(lc, 'contract', '') or getattr(getattr(lc, 'function', None), 'contract', '')), re.I) or
                       re.search(r'safemath', str(lc), re.I) for f in c.functions for lc in f.library_calls)
        ctx = _Ctx(c)
        pending = []        # (f, key, rawfacts) — collected first so ctx.post_call_any is complete before read-only reentrancy is set
        for f in c.functions_and_modifiers_declared:
            fp = os.path.realpath(f.source_mapping.filename.absolute) if f.source_mapping and f.source_mapping.filename else tgt
            key = (c.name, f.full_name)
            if fp != tgt or key in done or not f.nodes: continue
            if type(f).__name__.startswith('Modifier') or f.name.startswith('slitherConstructor'): continue
            done.add(key)
            try:
                facts = function_facts(f, ctx, solc_v, safemath)
            except Exception as e:
                facts = {'_error': 1}; sys.stderr.write('facts error %s %s: %s\n' % (path, f.full_name, traceback.format_exc(limit=2)))
            pending.append((f, key, facts))
        for f, key, facts in pending:      # second pass: read-only reentrancy — a view reads a var that some OTHER function writes post-call
            if facts.get('is_view') and not facts.get('reent_call') and not facts.get('_error'):
                try: rv = {v.name for v in f.all_state_variables_read()}
                except Exception: rv = set()
                if rv & ctx.post_call_any: facts['ro_reent_view'] = 1
            lines = f.source_mapping.lines if f.source_mapping else []
            rows.append(dict(file=path, contract=c.name, func=f.name, sig=f.full_name, ls=min(lines) if lines else 0, le=max(lines) if lines else 0,
                             solc='%d.%d.%d' % solc_v, facts={k: int(v) for k, v in facts.items() if v}, det=sorted(hits.get(key, ()))))
    return dict(file=path, ok=True, rows=rows)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('files', nargs='*'); ap.add_argument('--list'); ap.add_argument('--solc-dir'); ap.add_argument('--solc')
    ap.add_argument('--out', required=True); ap.add_argument('--jobs', type=int, default=1); ap.add_argument('--detectors', action='store_true')
    a = ap.parse_args()
    files = list(a.files) + ([l.strip() for l in open(a.list) if l.strip()] if a.list else [])
    op = gzip.open if a.out.endswith('.gz') else open
    n_ok = n_rows = 0
    with op(a.out, 'wt') as out:
        def emit(r):
            nonlocal n_ok, n_rows
            n_ok += r['ok']
            if not r['ok']: out.write(json.dumps(dict(file=r['file'], ok=False, error=r['error'])) + '\n')
            for row in r['rows']: out.write(json.dumps(row) + '\n'); n_rows += 1
        if a.jobs <= 1:
            for f in files: emit(analyze_file(f, a.solc_dir, a.solc, a.detectors))
        else:
            with ProcessPoolExecutor(a.jobs) as ex:
                for fu in as_completed([ex.submit(analyze_file, f, a.solc_dir, a.solc, a.detectors) for f in files]): emit(fu.result())
    print('files %d compiled %d function rows %d -> %s' % (len(files), n_ok, n_rows, a.out))


if __name__ == '__main__':
    main()
