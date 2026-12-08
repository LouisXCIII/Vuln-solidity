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
    for arr, fp in pushed_open.items():                  # DOS-R7: the same array walked from index 0 elsewhere, without pagination
        for f in ctx.funcs:
            if f is fp or f['kind'] != 'function':
                continue
            m = re.search(r'for\s*\([^;]*=\s*0\s*;\s*\w+\s*<\s*' + re.escape(arr) + r'\s*\.length', f['body'])
            if m and not any(re.match(r'(?i)_?(start\w*|from|offset|count|n|limit|batch\w*|end\w*|max\w*)$', p) for p in f['params']):
                _hit(out, ctx, f, f['body_start'] + m.start(), 'DOS_V10_QUEUE', 'DenialOfService')
                break
    return out
