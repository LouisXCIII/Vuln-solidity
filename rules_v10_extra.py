"""rules_v10_extra.py (RULES_V10, 2026-12-08) - remaining rules from pick_by_class/rules_v10/RESEARCH_tools_2026-12-08.md, text level on the
whole file (works on parse-only / import-missing files), using dos_v2.Ctx for functions, parameters, guards and reachability.
All tier C until measured and blind-audited. Each hit: dict(pid, vtype, line (1-based, file), func, func_line (1-based 'function' line)).

TOD_V10_UNBOUND_CLAIM  (TOD-R2) payout to msg.sender gated by keccak256(..)==stored / MerkleProof.verify / ecrecover whose checked data
                       does not include msg.sender: anyone can copy the pending transaction.
TOD_V10_SLIP_ONCHAIN   (TOD-R4) min-out of a swap/liquidity call computed in the same function from getAmountsOut/quote*/slot0/get_dy/
                       getAmountOut/preview* (a bound the sandwich itself moves). Excl.: bound from a parameter.
TOD_V10_SLIP_NOTPROP   (TOD-R5) the function takes min*/deadline/slippage parameters but none reaches the swap/liquidity call, no local
                       is derived from them before it, and no require()/if checks them afterwards.
TOD_V10_PERMIT         (TOD-R8 / DOS-R8) permit(..) outside try/catch followed by transferFrom: a copied permit makes the call revert.
DOS_V10_LOOPVAR        (DOS-R1, MadMax) for counter narrower than uint256 (or var) bounded by a storage array length.
DOS_V10_QUEUE          (DOS-R7) an open function pushes to a storage array with no minimum amount and another function walks that
                       array from index 0 without (start,count)/n pagination.
DOS_V10_GASGRIEF       (DOS-R4) a request is marked consumed (x[..]=true, nonces[..]++, delete x[..]) and then called with an explicit gas
                       amount and no gasleft() check (63/64 griefing).
ACC_V10_CB_AUTH        (AC-R5) protocol callback (onFlashLoan, executeOperation, receiveFlashLoan, uniswapV2Call, uniswapV3SwapCallback,
                       pancakeCall, tokensReceived, lzReceive, receiveFromBridge, …) that moves assets or writes state with no msg.sender
                       check; flash-loan callbacks that check msg.sender but not initiator == address(this).
ACC_V10_UUPS_EMPTY     (AC-R6) _authorizeUpgrade with an empty body and no access modifier.
INT_V10_BATCHMUL       (CVE-2018-10299 batchOverflow family) `X * arr.length` / `arr.length * X` on a parameter array, not through mul(),
                       in pre-0.8 code or an unchecked block (also inside a safeSub/sub argument: SafeMath does not protect the product).
INT_V10_LOOPSUB        (CVE-2018 multi-transfer family) a per-item `-= v` on a balance inside a loop over a parameter array while the
                       only bound check on v is done once before the loop, in pre-0.8 code or an unchecked block.
ACC_V10_COMPOSITE      (AC-R3, Ethainter) a sensitive sink (selfdestruct, delegatecall, upgradeTo*, transfer of the contract's balance)
                       guarded by a msg.sender check on V, while V is written by an unguarded open function.
"""
import re
import dos_v2 as _D

_SWAP = re.compile(r'\.\s*(swap\w*|exact(?:Input|Output)\w*|addLiquidity\w*|removeLiquidity\w*|exchange\w*|zap\w*)\s*(?:\{[^}]*\})?\s*\(')
_QUOTE = re.compile(r'\.\s*(getAmountsOut|getAmountOut|getAmountsIn|quote\w*|slot0|get_dy\w*|preview\w*|calc_token_amount)\s*\(')
_BOUNDP = re.compile(r'(?i)^_?(min\w*|\w*minOut\w*|\w*minAmount\w*|deadline\w*|\w*slippage\w*|\w*Min)$')
_PAY_SENDER = re.compile(r'(?:msg\.sender|_msgSender\(\))\s*\)?\s*\.\s*(?:transfer|send|call)\b|'
                         r'\.\s*(?:safeTransfer|transfer|_mint|mint)\s*\(\s*(?:msg\.sender|_msgSender\(\))')
_CB_NAMES = re.compile(r'^(onFlashLoan|executeOperation|receiveFlashLoan|uniswapV2Call|uniswapV3SwapCallback|uniswapV3MintCallback|'
                       r'pancakeCall|pancakeV3SwapCallback|algebraSwapCallback|tokensReceived|lzReceive|_?nonblockingLzReceive|receiveFromBridge|'
                       r'onTokenTransfer|onTransferReceived)$')
_SINK = re.compile(r'\bselfdestruct\s*\(|\bsuicide\s*\(|\.\s*delegatecall\s*\(|\bupgradeTo\w*\s*\(|'
                   r'\.\s*(?:transfer|send)\s*\(\s*address\s*\(\s*this\s*\)\s*\.\s*balance')
_MOVE = re.compile(r'\.\s*(?:transfer|safeTransfer|transferFrom|safeTransferFrom|call|mint|burn|_mint)\w*\s*[\({]')


def _hit(out, ctx, f, pos, pid, vtype):
    out.append(dict(pid=pid, vtype=vtype, line=ctx.text.count('\n', 0, pos) + 1, func=f['name'], func_line=f['line0'] + 1))


_FCTX = {}


def _token_is_user(obj, f, ctx):
    """True if the token receiver expression is chosen by the caller (rules_v11 G67 ctx_provenance.recv_class == 'USER')."""
    try:
        import sys as _s, os as _o
        p = _o.path.join(_o.path.dirname(_o.path.abspath(__file__)), 'pick_by_class', 'rules_v11_import')
        if p not in _s.path: _s.path.insert(0, p)
        import ctx_provenance as CP
        key = hash(ctx.text)
        if _FCTX.get('k') != key: _FCTX.update(k=key, v=CP.FileCtx(ctx.text))
        locals_ = {m.group(1): m.group(2) for m in re.finditer(r'\b[A-Za-z_]\w*(?:\s+(?:payable|memory|storage))?\s+([a-z_]\w*)\s*=\s*([^;]+);', f['body'])}
        return CP.recv_class(obj, set(f['params']), locals_, _FCTX['v']) == 'USER'
    except Exception:
        return False


def detect_file(src):
    ctx = _D.Ctx(src)
    out = []
    pushed_open = {}
    for f in ctx.funcs:
        if f['kind'] != 'function' or not f['name']:
            continue
        body, b0, params, hdr = f['body'], f['body_start'], f['params'], f['header']
        live = ctx.reachable_any(f) and not ctx.view(f)
        guarded = ctx.protected(f)
        # TOD-R2 unbound claim
        if live and _PAY_SENDER.search(body):
            for m in re.finditer(r'(?:require|assert|if)\s*\(([^;{]*(?:keccak256|sha3|MerkleProof\s*\.\s*verify\w*|ecrecover|\.recover)[^;{]*)', body):
                cond = m.group(1)
                names = [n for n in set(re.findall(r'\b([A-Za-z_]\w*)\b', cond)) if n not in ('require', 'keccak256', 'abi', 'encodePacked')]
                defs = ' '.join(re.findall(r'\b(?:' + '|'.join(map(re.escape, names)) + r')\s*=\s*([^;]+);', body)) if names else ''
                if not re.search(r'msg\.sender|_msgSender', cond + ' ' + defs):
                    _hit(out, ctx, f, b0 + m.start(), 'TOD_V10_UNBOUND_CLAIM', 'TransactionOrderDependence')
                    break
        # TOD-R4 / R5 slippage
        swaps = list(_SWAP.finditer(body))
        if live and swaps:
            qlocals = {v for v, rhs in re.findall(r'\b([A-Za-z_]\w*)\s*=\s*([^;]+);', body) if _QUOTE.search(rhs)}
            bparams = [p for p in params if _BOUNDP.match(p)]
            for m in swaps:
                e = _D.match_close(body, m.end() - 1, '(', ')')
                args = body[m.end():e] if e > 0 else ''
                uses_bp = any(re.search(r'\b' + re.escape(p) + r'\b', args) for p in bparams)
                if qlocals and not uses_bp and any(re.search(r'\b' + re.escape(q) + r'\b', args) for q in qlocals):
                    _hit(out, ctx, f, b0 + m.start(), 'TOD_V10_SLIP_ONCHAIN', 'TransactionOrderDependence')
                if bparams and not uses_bp and e > 0 and \
                        not any(re.search(r'(?:require|if)\s*\([^;]*\b' + re.escape(p) + r'\b', body[e:]) for p in bparams) and \
                        not any(re.search(r'\b\w+\s*=\s*[^;]*\b' + re.escape(p) + r'\b', body[:m.start()]) for p in bparams):
                    _hit(out, ctx, f, b0 + m.start(), 'TOD_V10_SLIP_NOTPROP', 'TransactionOrderDependence')
        # TOD-R8 permit griefing
        for m in re.finditer(r'\.\s*permit\s*\(', body):
            pre = body[:m.start()]
            if not re.search(r'\btry\s+[^;{]*$', pre[-300:]) and re.search(r'\btransferFrom\s*\(', body[m.end():]) and not re.search(r'allowance\s*\(', pre):
                _hit(out, ctx, f, b0 + m.start(), 'TOD_V10_PERMIT', 'TransactionOrderDependence')
                break
        # DOS-R1 narrow loop counter
        for m in re.finditer(r'for\s*\(\s*(?:uint(?:8|16|32|64)|var)\s+(\w+)\s*=[^;]*;\s*\1\s*<=?\s*([A-Za-z_][\w\.\[\]]*)\.length', body):
            if re.split(r'[\.\[]', m.group(2))[0] in ctx.state_vars:
                _hit(out, ctx, f, b0 + m.start(), 'DOS_V10_LOOPVAR', 'DenialOfService')
        # DOS-R7 queue growth: collect pushes by open, unguarded functions without a minimum amount
        if live and not guarded:
            for m in re.finditer(r'\b([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*\.\s*push\s*\(', body):
                if m.group(1) in ctx.state_vars and not re.search(r'(?:require|if)\s*\([^;]*(?:>=|>)\s*(?:MIN|min|minimum)\w*', body):
                    pushed_open.setdefault(m.group(1), f)
        # DOS-R4 gas griefing
        if live and not re.search(r'\bgasleft\s*\(', body):
            mk = re.search(r'\b\w+\s*\[[^\]]*\]\s*=\s*true\s*;|\bnonces?\s*\[[^\]]*\]\s*\+\+|\bdelete\s+\w+\s*\[', body)
            if mk:
                g = re.search(r'\.\s*call\s*\{[^}]*\bgas\s*:|\.\s*call\s*\.\s*gas\s*\(|\.\s*gas\s*\(', body[mk.end():])
                if g:
                    _hit(out, ctx, f, b0 + mk.end() + g.start(), 'DOS_V10_GASGRIEF', 'DenialOfService')
        # AC-R5 callbacks
        if _CB_NAMES.match(f['name']) and not re.search(r'\bonly\w+', hdr):
            if not re.search(r'msg\.sender|_msgSender', body):
                mv = _MOVE.search(body)
                if mv is None:
                    for w in re.finditer(r'(?<![\w\.])([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*(?:=|\+=|-=)(?!=)', body):
                        if w.group(1) in ctx.state_vars:
                            mv = w
                            break
                if mv is not None:
                    _hit(out, ctx, f, b0 + mv.start(), 'ACC_V10_CB_AUTH', 'WeakAccessMod')
            elif f['name'] in ('onFlashLoan', 'executeOperation', 'receiveFlashLoan') and re.search(r'\binitiator\b', hdr) and \
                    not re.search(r'initiator\s*==\s*address\s*\(\s*this\s*\)|address\s*\(\s*this\s*\)\s*==\s*initiator', body):
                _hit(out, ctx, f, b0, 'ACC_V10_CB_AUTH', 'WeakAccessMod')
        # AC-R6 empty _authorizeUpgrade
        if f['name'] == '_authorizeUpgrade' and not re.search(r'\S', body[1:-1]) and not re.search(r'\bonly\w+|\bauth\w*', hdr):
            _hit(out, ctx, f, f['start'], 'ACC_V10_UUPS_EMPTY', 'WeakAccessMod')
        # AC-R3 composite (Ethainter)
        sm = _SINK.search(body)
        if sm and live:
            gv = {a or b for a, b in re.findall(r'msg\.sender\s*[!=]=\s*([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*[!=]=\s*msg\.sender', body)}
            gv |= set(re.findall(r'\b([A-Za-z_]\w*)\s*\[\s*msg\.sender\s*\]', body))
            done = False
            for v in gv:
                if v not in ctx.state_vars or done:
                    continue
                for w in re.finditer(r'(?<![\w\.])' + re.escape(v) + r'\s*(?:\[[^\]]*\]\s*)?=(?!=)', ctx.text):
                    g = ctx.func_at_pos(w.start())
                    if g and g is not f and g['kind'] == 'function' and not ctx.is_ctor(g) and ctx.reachable_open(g) and not ctx.protected(g):
                        _hit(out, ctx, f, b0 + sm.start(), 'ACC_V10_COMPOSITE', 'WeakAccessMod')
                        done = True
                        break
    m08 = re.search(r'pragma\s+solidity\s*[\^>=<~ ]*\s*0\s*\.\s*(\d+)', ctx.text)
    old = m08 is not None and int(m08.group(1)) < 8
    for f in ctx.funcs:
        if f['kind'] != 'function' or not f['name'] or not ctx.reachable_any(f):
            continue
        body, b0, params = f['body'], f['body_start'], f['params']
        arrs = [p for p, t in params.items() if '[]' in t.replace(' ', '')]
        if not arrs or not (old or 'unchecked' in body):
            continue
        A = '|'.join(map(re.escape, arrs))
        m = re.search(r'\b\w+\s*\*\s*(?:' + A + r')\s*\.\s*length\b|\b(?:' + A + r')\s*\.\s*length\s*\*\s*\w+', body)
        if m:
            _hit(out, ctx, f, b0 + m.start(), 'INT_V10_BATCHMUL', 'IntegerUO')
        lp = re.search(r'for\s*\([^;]*;\s*\w+\s*<\s*(?:' + A + r')\s*\.\s*length[^)]*\)\s*\{?', body)
        if lp:
            seg = body[lp.end():lp.end() + 600]
            sm = re.search(r'\b\w+\s*\[\s*(?:msg\.sender|_from|from)\s*\]\s*-=\s*(\w+)', seg)
            if sm and sm.group(1) in params and re.search(r'(?:require|if)\s*\([^;]*\b' + re.escape(sm.group(1)) + r'\b', body[:lp.start()]):
                _hit(out, ctx, f, b0 + lp.end() + sm.start(), 'INT_V10_LOOPSUB', 'IntegerUO')
    TS = r'(?:\bblock\s*\.\s*timestamp\b|\bnow\b(?!\s*\())'
    for f in ctx.funcs:                                    # SWC-116/120: timestamp as entropy, exact equality, sub-15-minute window
        if not f['name']:
            continue
        body, b0 = f['body'], f['body_start']
        if not re.search(TS, body):
            continue
        tv = set(re.findall(r'\b(?:uint\d*|int\d*|bytes32|uint)\s+(\w+)\s*=\s*[^;]*' + TS, body))   # locals holding the timestamp
        src = TS if not tv else '(?:' + TS + '|\\b(?:' + '|'.join(map(re.escape, tv)) + r')\b)'
        # SWC-120: entropy only when the value decides an outcome. A hash used as an id/nonce (`id = keccak256(.., ts, ..)`) and
        # epoch alignment (`ts % INTERVAL`, `ts % 1 days`) are not randomness (ledger v10_pc4: 17 FP of that kind).
        HS = r'\b(?:keccak256|sha3|sha256|ripemd160)\s*\((?:[^;]*?)' + src
        m = None
        for st in re.finditer(r'[^;{}]*' + HS + r'[^;]*;', body):
            s_ = st.group(0)
            if re.search(r'%|\b\w*(?:win|rand|seed|lucky|random|result|outcome|winner|dice|lottery|pick|chosen|index)\w*\s*=', s_, re.I) \
                    or re.search(r'\bu?int\d*\s*\(\s*(?:keccak256|sha3|sha256)', s_):
                m = st; break
            v_ = re.match(r'\s*(?:bytes32|uint\d*)?\s*(\w+)\s*=', s_)
            if v_ and re.search(r'\b' + re.escape(v_.group(1)) + r'\b\s*%|u?int\d*\s*\(\s*' + re.escape(v_.group(1)) + r'\s*\)\s*%', body[st.end():]):
                m = st; break
        if m is None:
            for mm in re.finditer(src + r'\s*%\s*\(?\s*([\w.]+)(\s*(?:seconds|minutes|hours|days|weeks|years))?', body):
                d, unit = mm.group(1), mm.group(2)
                align = (unit or re.match(r'[A-Z_][A-Z0-9_.]*$', d) or re.search(r'INTERVAL|PERIOD|EPOCH|WEEK|DAY|DURATION|CYCLE|ROUND', d, re.I)
                         or (d.isdigit() and int(d) >= 3600))
                if not align:
                    m = mm; break
        if m is None:
            m = re.search(r'\b\w*(?:win|rand|seed|lucky|random|result|outcome|winner)\w*\s*=\s*[^;]*' + TS + r'\s*/\s*\d', body, re.I)
        if m:
            _hit(out, ctx, f, b0 + m.start(), 'TIME_V10_ENTROPY', 'Timestamp')
        # exact equality: skip the "already updated in this block" guard (`last.. == block.timestamp` → early return / skip)
        m = None
        # left side may be any expression, e.g. `startTime + (5 * 1 days) == block.timestamp` (2026-12-11: the old `[\w.$\[\]]+` left side
        # missed it; found on SolidiFI, so SolidiFI numbers after this change are development numbers)
        for mm in re.finditer(r'(?<![=!<>])[!=]=(?!=)\s*' + TS + r'|' + TS + r'\s*[!=]=(?!=)\s*([\w.$\[\]()]+)', body):
            other = mm.group(1) if mm.group(1) else re.split(r'\(|&&|\|\||,|;|\{', body[max(0, mm.start() - 120):mm.start()])[-1]
            if not re.search(r'last|updat|accru|harvest|sync|checkpoint|stamp|prev', other, re.I):
                m = mm; break
        if m:
            _hit(out, ctx, f, b0 + m.start(), 'TIME_V10_EQ', 'Timestamp')
        for m in re.finditer(r'(?:' + TS + r'\s*-\s*\w[\w.\[\]]*|\w[\w.\[\]]*\s*-\s*' + TS + r')\s*(?:<=?|>=?)\s*(\d+)\s*(seconds|minutes)?\b(?!\s*(?:hours|days|weeks|years|\*|e\d))', body):
            n = int(m.group(1)) * (60 if m.group(2) == 'minutes' else 1)
            if 0 < n <= 900:
                _hit(out, ctx, f, b0 + m.start(), 'TIME_V10_SHORTWIN', 'Timestamp'); break
    # RET_V10_ERC20 (SWC-104 / CWE-252, blind audit v1): a raw ERC20 transfer/transferFrom or an address.send whose bool is dropped,
    # in a function that also updates accounting as if it succeeded. Not: safeTransfer*, ERC721/1155 (token ids, nft receivers),
    # approve, single-argument ETH transfer (reverts), captured/checked results.
    for f in ctx.funcs:
        if f['kind'] != 'function' or not f['name'] or ctx.view(f):
            continue
        body, b0 = f['body'], f['body_start']
        acct = re.search(r'\b\w+\s*\[[^\]]+\](?:\s*\[[^\]]+\])?(?:\.\w+)?\s*(?:[-+]?=)(?!=)|\b\w+(?:\.\w+)?\s*[-+]=', body)
        if not acct:
            continue
        for m in re.finditer(r'(?:^|(?<=[;{}]))\s*((?:[A-Za-z_]\w*(?:\s*\([^;()]*(?:\([^;()]*\))?[^;()]*\))?|[\w.\[\]]+)(?:\.[\w\[\]]+(?:\([^;()]*\))?)*)\s*\.\s*(transfer|transferFrom|send)\s*\(([^;]*)\)\s*;', body):
            obj, fn_, args = m.group(1), m.group(2), m.group(3)
            if re.match(r'(?:return|require|assert|if|emit|bool|super)\b', obj) or re.search(r'721|1155|nft|NFT|Nft|collection|IERC721|ERC721', obj):
                continue
            na = len([x for x in re.split(r',(?![^()]*\))', args) if x.strip()])
            if fn_ == 'transfer' and na != 2: continue
            if fn_ == 'transferFrom' and (na != 3 or re.search(r'\b(?:token_?[iI]d|_?id|nftId|tokenIds?\[)', args.split(',')[-1])): continue
            if fn_ == 'send' and na != 1: continue
            _hit(out, ctx, f, b0 + m.start(1), 'RET_V10_ERC20', 'UnusedReturn')
            # RET_V11_USER_TOKEN (v10.1, 2026-12-12; agent-rated gold A3: under the "exploitable" principle a raw transfer of a FIXED token
            # that reverts anyway is SAFE): keep the label-tier variant only for ETH send (the recipient can make it fail) or a token whose
            # address the caller chooses (parameter, local derived from one, or storage an unguarded function writes; ctx_provenance).
            if fn_ == 'send' or _token_is_user(obj, f, ctx):
                _hit(out, ctx, f, b0 + m.start(1), 'RET_V11_USER_TOKEN', 'UnusedReturn')
            break
    # DOS_V10_PUSH_REVERT (SWC-113 DoS with failed call; blind audit v1 true pattern): a loop over a state array that any caller can
    # grow sends ETH to each element with a reverting primitive (transfer, require(send), require(call{value})). One recipient that
    # reverts (a contract without payable fallback) blocks the whole loop for everyone.
    open_push = set()
    for f in ctx.funcs:
        if f['kind'] == 'function' and f['name'] and ctx.reachable_any(f) and not ctx.protected(f):
            open_push |= {m.group(1) for m in re.finditer(r'\b([A-Za-z_]\w*)\s*\.\s*push\s*\(', f['body']) if m.group(1) in ctx.state_vars}
    for f in ctx.funcs:
        if f['kind'] != 'function' or not open_push:
            continue
        body, b0 = f['body'], f['body_start']
        for m in re.finditer(r'for\s*\([^;]*;\s*(\w+)\s*<\s*(' + '|'.join(map(re.escape, open_push)) + r')\s*\.\s*length[^)]*\)\s*\{', body):
            i, arr = m.group(1), m.group(2)
            e = _D.match_close(body, m.end() - 1, '{', '}')
            lb = body[m.end():e] if e > 0 else body[m.end():m.end() + 800]
            el = r'(?:' + re.escape(arr) + r'\s*\[\s*' + re.escape(i) + r'\s*\](?:\s*\.\s*\w+)?'
            for v in re.findall(r'\b(?:address(?:\s+payable)?|\w+(?:\s+(?:memory|storage))?)\s+(\w+)\s*=\s*' + re.escape(arr) + r'\s*\[\s*' + re.escape(i) + r'\s*\]', lb):
                el += '|' + re.escape(v) + r'(?:\s*\.\s*\w+)?'
            el += ')'
            rcv = r'(?:payable\s*\(\s*' + el + r'\s*\)|' + el + r')'
            if re.search(rcv + r'\s*\.\s*transfer\s*\(', lb) or re.search(r'(?:require|assert)\s*\(\s*' + rcv + r'\s*\.\s*(?:send|call)', lb) \
                    or re.search(r'\(\s*bool\s+(\w+)\s*,?[^)]*\)\s*=\s*' + rcv + r'\s*\.\s*call\s*\{\s*value[^;]*;\s*require\s*\(\s*\1', lb):
                _hit(out, ctx, f, b0 + m.start(), 'DOS_V10_PUSH_REVERT', 'DenialOfService'); break
    # DOS_V10_STRICT_BAL (SWC-132 unexpected balance; Slither incorrect-equality): an exact (in)equality on this contract's own ETH or token
    # balance gates execution; anyone can force-send ETH (selfdestruct) or transfer tokens to break it.
    # DOS_V10_APPROVE_NONZERO (USDT-style approve race guard): approve(spender, amount ≠ 0) on a token that is not fixed in the code, with no
    # approve(spender, 0) before it in the same function; tokens that require a zero allowance first make the call revert forever.
    for f in ctx.funcs:
        if f['kind'] != 'function' or not f['name'] or not ctx.reachable_any(f) or ctx.view(f):
            continue
        body, b0 = f['body'], f['body_start']
        SB = r'(?:address\s*\(\s*this\s*\)\s*\.\s*balance|this\s*\.\s*balance|\.\s*balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\))'
        m = re.search(r'(?:require|assert)\s*\([^;]*(?:' + SB + r'\s*==(?!=)|==\s*[^;,)]*' + SB + r')', body) or \
            re.search(r'if\s*\([^)]*(?:' + SB + r'\s*!=|!=\s*[^)]*' + SB + r')[^)]*\)\s*(?:\{\s*)?revert', body)
        if m:
            _hit(out, ctx, f, b0 + m.start(), 'DOS_V10_STRICT_BAL', 'DenialOfService')
        for m in re.finditer(r'(?:^|(?<=[;{}]))\s*([\w.\[\]()]+?)\s*\.\s*approve\s*\(\s*([^,;]+?)\s*,\s*([^;]+?)\)\s*;', body):
            obj, sp, amt = m.group(1), m.group(2), m.group(3).strip()
            if re.fullmatch(r'0|uint\d*\(\s*0\s*\)', amt) or re.search(r'max|MAX|type\s*\(\s*uint', amt):
                continue
            if re.search(r'\b(?:WETH|weth|DAI|dai|USDC|usdc|lp|LP|pair|Pair|this)\b', obj):
                continue
            prior = body[:m.start()]
            if re.search(re.escape(obj) + r'\s*\.\s*approve\s*\(\s*' + re.escape(sp) + r'\s*,\s*0\s*\)', prior):
                continue
            _hit(out, ctx, f, b0 + m.start(1), 'DOS_V10_APPROVE_NONZERO', 'DenialOfService'); break
    # ACC_V10_DELEGATE_PRIV / ACC_V10_IDOR_FROM (AChecker / Ethainter; relabel_ac_v1 misses: the privileged effect sits in an internal callee).
    # A public/external, non-view function with no caller check anywhere in its body or modifiers that
    #   DELEGATE_PRIV: calls an internal privileged primitive (_set*, _mint, _burn, _pause, _unpause, _upgrade*, _grantRole, _revokeRole,
    #                  _transferOwnership, _setOwner, selfdestruct) or approves a contract-held token to a caller-chosen spender;
    #   IDOR_FROM:     moves/burns the assets of a caller-chosen address parameter (transferFrom/_transfer/_burn/_transferFrom(P, ...))
    #                  with no allowance/approval/ownership/signature check of P.
    CALLER = r'msg\.sender|_msgSender\s*\(|tx\.origin|ecrecover|\.recover\s*\(|isValidSignature|verify\w*\s*\(|hasRole|_checkRole|_checkOwner|onlyRole|auth\w*\s*\('
    for f in ctx.funcs:
        if f['kind'] != 'function' or not f['name'] or not ctx.reachable_any(f) or ctx.view(f) or ctx.protected(f):
            continue
        body, b0, params, hdr = f['body'], f['body_start'], f['params'], f['header']
        if not re.search(r'\b(?:public|external)\b', hdr) or re.search(CALLER, body) or re.search(r'\b(?:only\w+|auth|requiresAuth|whenNotPaused\w*|initializer|reinitializer\s*\(|onlyInitializing)\b', hdr.split(')', 1)[-1] if ')' in hdr else hdr):
            continue
        if re.match(r'_|initiali[sz]e$|constructor', f['name']):
            continue
        m = re.search(r'(?:^|[^.\w])(_set[A-Z]\w*|_mint|_burn|_pause|_unpause|_upgrade\w*|_grantRole|_revokeRole|_transferOwnership|_setOwner|selfdestruct|suicide)\s*\(', body)
        if not m:
            m = re.search(r'\.\s*(?:safeApprove|approve|forceApprove|safeIncreaseAllowance)\s*\(\s*(' + '|'.join(map(re.escape, params)) + r')\b', body) if params else None
        if m:
            _hit(out, ctx, f, b0 + m.start(), 'ACC_V10_DELEGATE_PRIV', 'AccessControl')
            continue
        aps = [p for p, t in params.items() if re.match(r'address', t.strip()) and re.match(r'(?i)_?(?:from|account|owner|holder|seller|user|src|sender)$', p)]
        if aps and not re.search(r'allowance|_spendAllowance|isApprovedForAll|getApproved|ownerOf|approved|permit', body):
            A = '|'.join(map(re.escape, aps))
            m = re.search(r'(?:\.\s*(?:transferFrom|safeTransferFrom)|(?:^|[^.\w])(?:_transferFrom|_transfer|_burn|_burnFrom|_spend\w*))\s*\(\s*(?:[^,;()]*,\s*)?(?:' + A + r')\s*[,)]', body)
            if m:
                _hit(out, ctx, f, b0 + m.start(), 'ACC_V10_IDOR_FROM', 'AccessControl')
    # INT_V10_UNGUARDED_SUB (SWC-101; relabel_int_v1 true shape "subtraction in a public function with no balance check"): in pre-0.8 code
    # or an unchecked block, `X -= v` / `y = X - v` where v is a caller-controlled parameter (or msg.value), no SafeMath on it, and no
    # require/if/assert before it that compares v with X (or X's root variable); public, not owner-only.
    if old or 'unchecked' in ctx.text:
        for f in ctx.funcs:
            if f['kind'] != 'function' or not f['name'] or not ctx.reachable_any(f) or ctx.protected(f) or ctx.view(f):
                continue
            body, b0, params = f['body'], f['body_start'], f['params']
            if not old and 'unchecked' not in body:
                continue
            nums = [p_ for p_, t in params.items() if re.match(r'u?int', t.strip())]
            V = nums + ['msg.value']
            if not nums:
                continue
            VR = '|'.join(re.escape(v) for v in V)
            for m in re.finditer(r'([A-Za-z_][\w.]*(?:\s*\[[^\]]+\])*)\s*-=\s*(' + VR + r')\b(?!\s*[*/])|=\s*([A-Za-z_][\w.]*(?:\s*\[[^\]]+\])*)\s*-\s*(' + VR + r')\b(?!\s*[*/(.])', body):
                X, v = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
                root = re.split(r'[\[.\s]', X)[0]
                pre = body[:m.start()]
                guard = re.search(r'(?:require|assert|if|while)\s*\([^;{]*(?:\b' + re.escape(v) + r'\b[^;{]*\b' + re.escape(root) + r'\b|\b' + re.escape(root) + r'\b[^;{]*\b' + re.escape(v) + r'\b)', pre)
                if guard or re.search(r'\.\s*sub\s*\(', body[m.start() - 40:m.end() + 5]):
                    continue
                _hit(out, ctx, f, b0 + m.start(), 'INT_V10_UNGUARDED_SUB', 'IntegerUO'); break
    _int_v11(ctx, out, old)
    # TOD_V10_USER_PARAM (SWC-114 front-running by a non-admin party; relabel_tod_v1 "other": referrer raises referrerFees[msg.sender],
    # order creator changes limitPrice before fillOrder). A public, unprotected setter writes a price/fee/rate-like value keyed by the
    # caller (M[msg.sender] = p, or a struct field of an entry the caller owns) straight from a parameter with no delay; another public
    # function reads M[x] / entry.field for x chosen by its caller and the value feeds an amount, with no bound parameter in that function.
    PNAME = r'(?i:\w*(?:fee|price|rate|ratio|percent|bps|limit|premium|spread|commission|royalt)\w*)'
    setters = {}
    for f in ctx.funcs:
        if f['kind'] != 'function' or not f['name'] or not ctx.reachable_any(f) or re.search(r'\b(?:only\w+|auth|requiresAuth)\b', f['header'].split(')', 1)[-1]) or re.search(r'msg\.sender\s*==\s*(?:owner|admin|governance|_owner)\b|_checkOwner|onlyRole|hasRole', f['body']) or ctx.view(f):
            continue
        for m in re.finditer(r'\b(' + PNAME + r')\s*\[\s*(?:msg\.sender|_msgSender\(\))\s*\]\s*=\s*(\w+)\s*;|\b(\w+)\s*\.\s*(' + PNAME + r')\s*=\s*(\w+)\s*;', f['body']):
            var, val = (m.group(1), m.group(2)) if m.group(1) else (m.group(4), m.group(5))
            if val in f['params'] and not re.search(r'(?:require|if)\s*\([^;]*\b' + re.escape(val) + r'\b\s*(?:<=?|>=?)', f['body'][:m.start()]) \
                    and not re.search(r'delay|timelock|pending|effective|activat', f['body'], re.I):
                setters[var] = f
    for var, g in setters.items():
        for f in ctx.funcs:
            if f is g or f['kind'] != 'function' or not f['name'] or not ctx.reachable_any(f) or ctx.view(f):
                continue
            body, b0 = f['body'], f['body_start']
            if any(_BOUNDP.match(p_) for p_ in f['params']) or re.search(r'(?i)max\w*(?:fee|price)|min\w*(?:out|amount|received)', ' '.join(f['params'])):
                continue
            m = re.search(r'(?:\b' + re.escape(var) + r'\s*\[[^\]]+\]|\.\s*' + re.escape(var) + r'\b)[^;]*[*/][^;]*;|[*/]\s*(?:\w+\s*\.\s*)?' + re.escape(var) + r'\b', body)
            if m and re.search(r'transfer|send|call\s*\{|_mint|_burn|safeTransfer|msg\.value', body):
                _hit(out, ctx, f, b0 + m.start(), 'TOD_V10_USER_PARAM', 'TransactionOrderDependence'); break
    for arr, fp in pushed_open.items():                  # DOS-R7: the same array walked from index 0 elsewhere, without pagination
        for f in ctx.funcs:
            if f is fp or f['kind'] != 'function':
                continue
            m = re.search(r'for\s*\([^;]*=\s*0\s*;\s*\w+\s*<\s*' + re.escape(arr) + r'\s*\.length', f['body'])
            if m and not any(re.match(r'(?i)_?(start\w*|from|offset|count|n|limit|batch\w*|end\w*|max\w*)$', p) for p in f['params']):
                _hit(out, ctx, f, f['body_start'] + m.start(), 'DOS_V10_QUEUE', 'DenialOfService')
                break
    return out


# ---- INT_V11_USER_OPERAND (v10.2, 2026-12-13) ----
# SWC-101 under the "exploitable by an untrusted actor" reading the user kept (2026-12-12). INT_011 failed PREREG v1 (9/50 on agent
# gold); the raters' reasons on its 41 SAFE items: subtraction guarded by an earlier if/while/require, owner-only operands, operands
# bounded by msg.value or the token supply, wrap only in an RNG seed / event. In pre-0.8 code or an unchecked block, in a function any
# caller reaches with no auth check, this fires on
#   - `A - B` / `A -= B` with a caller-chosen operand on either side (integer parameter, a local computed from one, msg.value) and no
#     require/assert/if/while before it that mentions both operands' root names;
#   - `A + B` / `A * B` / `+=` / `*=` with a caller-chosen integer parameter (or local from one; never msg.value) that no earlier
#     condition bounds on its own (`v <= X`, `X >= v`: a comparison whose side is the wrapping sum itself is the bug, not a bound),
#     and no overflow check `A + v >= A` anywhere in the function;
# and only when the result reaches storage (a state-variable write, directly or through a local), a require/if/assert condition, or a
# value transfer. Not inside emit / keccak256 / sha3 / sha256 arguments.
_I11_OPND = r'(?:[A-Za-z_][\w.]*(?:\s*\[[^\[\]]*\])*|\d+)'
_I11_BIN = re.compile(r'(' + _I11_OPND + r')\s*(?<![+\-*/])([-+*])(?![=+\-*/])\s*(?=(' + _I11_OPND + r'))(?!\d+\s*(?:days|hours|minutes|weeks|seconds|ether|finney|szabo|wei)\b)')
_I11_CMPD = re.compile(r'(' + _I11_OPND + r')\s*([-+*])=(?!=)\s*(?=(' + _I11_OPND + r'))')
_I11_CMP = re.compile(r'(?:require|assert|if|while)\s*\(([^;{]*)')


def _i11_root(e):
    return re.split(r'[\[.\s(]', e.strip())[0]


def _i11_bounded(v, pre):
    for c in _I11_CMP.finditer(pre):
        for part in re.split(r'&&|\|\|', c.group(1)):
            sides = re.split(r'<=|>=|(?<![<>=!])[<>](?![<>=])', part)
            if len(sides) < 2:
                continue
            if any(s.strip().strip('()').strip() == v for s in sides):
                return True
    return False


def _int_v11(ctx, out, old):
    unch = [(m.end() - 1, _D.match_close(ctx.text, m.end() - 1)) for m in re.finditer(r'\bunchecked\s*\{', ctx.text)]
    if not old and not unch:
        return
    for f in ctx.funcs:
        if f['kind'] != 'function' or not f['name'] or ctx.view(f) or ctx.protected(f) or not ctx.reachable_open(f):
            continue
        body, b0, params = f['body'], f['body_start'], f['params']
        U = {p_ for p_, t in params.items() if re.match(r'u?int\d*$', t.strip().split()[0] if t.strip() else '')}
        if not U and 'msg.value' not in body:
            continue
        for lm in re.finditer(r'\b(?:u?int\d*\s+)?([a-z_]\w*)\s*=(?!=)\s*([^;]+);', body):   # one pass of local taint, in order
            if lm.group(1) not in ctx.state_vars and lm.group(1) not in params and \
                    any(re.search(r'\b' + re.escape(u) + r'\b', lm.group(2)) for u in U) and '.length' not in lm.group(2):
                U.add(lm.group(1))
        UR = U | {'msg.value'}
        for m in sorted(list(_I11_BIN.finditer(body)) + list(_I11_CMPD.finditer(body)), key=lambda x: x.start()):
            a, op, b = m.group(1), m.group(2), m.group(3)
            pos = b0 + m.start()
            if not old and not any(s < pos < e for s, e in unch):
                continue
            if a.isdigit() and b.isdigit():
                continue
            st0 = max(body.rfind(';', 0, m.start()), body.rfind('{', 0, m.start()), body.rfind('}', 0, m.start())) + 1
            st1 = body.find(';', m.end())
            stmt = body[st0:st1 if st1 > 0 else len(body)]
            if re.search(r'^\s*(?:emit|for)\b|keccak256|sha3|sha256|\.length\b', stmt):
                continue
            if re.search(r'\b(?:add|sub|mul|safe\w+)\s*\(', body[max(0, m.start() - 30):m.start()]):
                continue
            pre = body[:m.start()]
            if op == '-':
                if not ({a, b} & UR) and not ({_i11_root(a), _i11_root(b)} & U):
                    continue
                ra, rb = re.escape(_i11_root(a)), re.escape(_i11_root(b))
                if a.isdigit() or b.isdigit():
                    other = rb if a.isdigit() else ra
                    if re.search(r'(?:require|assert|if|while)\s*\([^;{]*\b' + other + r'\b', pre):
                        continue
                elif re.search(r'(?:require|assert|if|while)\s*\([^;{]*(?:\b' + ra + r'\b[^;{]*\b' + rb + r'\b|\b' + rb + r'\b[^;{]*\b' + ra + r'\b)', pre):
                    continue
            else:
                us = [x for x in (a, b) if x in U]
                if not us:
                    continue
                if all(_i11_bounded(v, pre) for v in us):
                    continue
                o = b if a in us else a
                if re.search(r'\b' + re.escape(_i11_root(o)) + r'\b\s*' + re.escape(op) + r'[^;]*(?:>=?|<=?)\s*\b' + re.escape(_i11_root(o)) + r'\b', body):
                    continue
            # sink: storage write, condition, value transfer (directly or through a local assigned here)
            lhs = re.match(r'\s*(?:u?int\d*\s+)?([A-Za-z_]\w*)[^=;]*?(?<![=!<>])(?:[-+*/]?=)(?!=)', stmt)
            cond = re.search(r'\b(?:require|assert|if)\s*\(', stmt)
            xfer = re.search(r'\.\s*(?:transfer|send|call|_mint|mint|safeTransfer\w*)\b|_transfer\s*\(', stmt)
            sink = bool(cond or xfer)
            if lhs and not sink:
                L = lhs.group(1)
                if L in ctx.state_vars and L not in ctx.constants:
                    sink = True
                elif L not in ctx.state_vars:
                    rest = body[st1:] if st1 > 0 else ''
                    for u in re.finditer(r'[^;{}]*\b' + re.escape(L) + r'\b[^;{}]*;', rest):
                        s2 = u.group()
                        l2 = re.match(r'\s*([A-Za-z_]\w*)[^=;]*?(?<![=!<>])(?:[-+*/]?=)(?!=)', s2)
                        if re.search(r'\b(?:require|assert|if)\s*\(|\.\s*(?:transfer|send|call|_mint|mint|safeTransfer\w*)\b|_transfer\s*\(', s2) or \
                                (l2 and l2.group(1) in ctx.state_vars and l2.group(1) not in ctx.constants):
                            sink = True
                            break
            if sink:
                _hit(out, ctx, f, pos, 'INT_V11_USER_OPERAND', 'IntegerUO')
                break


# ---- shared AccessControl false-positive filter (blind audit v3, 160 random ACC_V10_* hits: precision 0.05-0.25) ----
_AC_BODY_AUTH = re.compile(r'\b(?:_check\w*(?:Role|Access|Owner|Admin|Auth|Caller|Permission)\w*|_only\w+|only\w*Role|_require\w*(?:Caller|Owner|Admin|Auth|Sender)\w*|'
                           r'_auth\w*|requiresTrust|timelocked|_isAuthorized|_validateCaller\w*|_assertCaller\w*|checkCaller\w*|isAuthorized)\s*\(|'
                           r'require\s*\(\s*(?:msg\.sender|_?msgSender\s*\(\s*\))\s*==|if\s*\(\s*(?:msg\.sender|_?msgSender\s*\(\s*\))\s*!=')
_AC_INIT_MOD = re.compile(r'\b(?:initializer|reinitializer|onlyInitializing|onlyDelegateCall|onlyDelegated|onlyProxy)\b')


def acc_false_positive(func_src, file_src=''):
    """True when an ACC_V10_* hit sits in a function that is safe by one of the audited reasons:
    a thin override delegating to super/parent (allowance/approval enforced there), authorization done in the body,
    an initializer-style modifier, or a library function operating on a storage pointer."""
    hdr, _, body = func_src.partition('{')
    if re.search(r'\bsuper\s*\.\s*\w+\s*\(', body) and len(re.findall(r';', body)) <= 3:
        return True
    if _AC_BODY_AUTH.search(body) or _AC_INIT_MOD.search(hdr):
        return True
    if re.search(r'\bstorage\b', hdr) and re.search(r'\blibrary\s+\w+', file_src):
        return True
    return False
