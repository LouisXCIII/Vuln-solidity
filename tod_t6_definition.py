"""
tod_t6_definition.py  (2026-12-07)  --  TOD_T6: DeFi transaction-order dependence (sandwich / slippage / deadline / spot price)
================================================================================
Behind env flag TOD_T6=1 (default OFF: detect_file returns []).  Does NOT modify tod_v2 (pinned); it only imports its
read-only helpers (FileContext, blank, call_args, match_close).  Anchor pids are named TOD_DEFI_* so they never collide
with tod_v2's own 'TOD_T6' (unhidden move) pid.

Definition (DeFi TOD, SWC-114 family): the amount a user receives / pays in a value-moving call to an AMM, router, pool
or vault depends on state that a front-runner can move in the same block, and no caller-supplied bound (min-out, max-in,
deadline) limits it.  Designed ONLY on TOD-core TRAIN rows of trainset_v1 (audit / pairs_v3 / forge positives, TRAIN
side of a sha1(group)%5 split); never on val/test/sealed.

  TOD_DEFI_ZERO      literal min-out: a swap / liquidity / stake call passes literal 0 in a min position (named field
                     min*: 0 / amountOutMinimum: 0, positional 0 after the first argument, or the only argument of a
                     payable stake{value:}(0)); or an internal call passes literal 0 to a callee parameter named min*.
                     Tier B.
  TOD_DEFI_DEADLINE  deadline that never binds: deadline: block.timestamp / now / type(uint).max as a struct field or as
                     the last argument of a swap / liquidity call (or to a callee parameter named deadline). Tier C.
  TOD_DEFI_NOBOUND   external swap / exchange / exact* / sell / buy / add|remove|increase|decreaseLiquidity /
                     depositLiquidity / join|exitPool / pool.mint|burn call where no caller-supplied bound reaches the
                     call: no function parameter (or struct-parameter field) named min|max|slippage|deadline|expect|
                     limit|worst|threshold|tolerance|minimum flows (param -> local assignments -> argument) into the call
                     arguments, and no require/if/assert compares a bound-tainted value.  Tier B.
  TOD_DEFI_4626      ERC4626-shaped external deposit/mint (2 args, 2nd an address) or withdraw/redeem (3 args) with the
                     same no-bound condition.  Tier C.
  TOD_DEFI_4626ENTRY the function itself is a public ERC4626 entry (deposit/mint/withdraw/redeem with no bound param)
                     that prices through preview* / convertTo* / totalAssets.  Tier C (fires on every plain ERC4626).
  TOD_DEFI_CALLEE    a function calls an internal callee (depth <= 2) that contains an unbounded sink above, and passes
                     it no bound-tainted argument.  Anchor: the call to the callee.  Tier C.
  TOD_DEFI_SPOT      spot value used for pricing: getReserves() / slot0() / getAmountsOut / get_dy / get_virtual_price /
                     X.balanceOf(address(this)) read into a local (or inline) and used in a * or / or mulDiv expression
                     in a state-changing function; balance deltas (before/after subtraction) are excluded.  Tier B.
  TOD_DEFI_NODEADLINE public function with a caller min bound but no deadline parameter/field, making a swap/liquidity
                     sink call.  Tier C.

API (same shape as tod_v2.detect_file):
    detect_file(file_source) -> [dict(line0, pid, sub, tier, func, func_line0, code)]     (line0 is 0-based in the file)
    enabled() -> bool
================================================================================
"""
import os
import re

import tod_v2 as _V

BOUND = re.compile(r'min|max|slippage|deadline|expect|limit|worst|threshold|toleran|bound|least|atmost', re.I)
DEADLINE = re.compile(r'deadline|expir|validUntil|validTo', re.I)
SWAPN = r'swap\w*|exchange\w*|exact(?:Input|Output)\w*|sell\w*|buy\w*|trade\w*|zap\w*|unstakeAndRedeem\w*'
LIQN = r'addLiquidity\w*|removeLiquidity\w*|increaseLiquidity|decreaseLiquidity|depositLiquidity|withdrawLiquidity|joinPool|exitPool'
VAULTN = r'deposit|mint|redeem|withdraw|stake|burn'
_CALL = re.compile(r'(?<![\w$])((?:[A-Za-z_]\w*\s*\([^()]*\)|[A-Za-z_][\w\[\]]*)(?:\s*\.\s*[A-Za-z_]\w*\s*\(\s*\))?)\s*\.\s*'
                   r'(' + SWAPN + '|' + LIQN + '|' + VAULTN + r')\s*(\{[^{}]*\})?\s*\(')
_NOT_RECV = re.compile(r'^(?:super|this|msg|abi|address|SafeERC20|Math|FullMath|SafeMath|_?[a-z]\w*Lib|type)$')
_POOLRECV = re.compile(r'pool|pair|amm|uniswap|curve|balancer|vault|position', re.I)
_ZERO = re.compile(r'\s*(?:0|uint(?:256|128)?\s*\(\s*0\s*\))\s*')
_NOWMAX = re.compile(r'^\s*(?:block\.timestamp|now|type\s*\(\s*uint\d*\s*\)\s*\.\s*max|uint\d*\s*\(\s*-\s*1\s*\)|2\s*\*\*\s*256\s*-\s*1)\s*$')
_SPOT = re.compile(r'\.\s*(?:getReserves|slot0|getAmountsOut|getAmountOut|get_dy\w*|get_virtual_price|getSpotPrice)\s*\(|'
                   r'\.\s*balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)')
_CMP = re.compile(r'\b(?:require|assert|if)\s*\(|revert\b')
_IDENT = re.compile(r'[A-Za-z_]\w*')


def enabled():
    return os.environ.get('TOD_T6', '0') == '1'


def _kind(name):
    if re.fullmatch(SWAPN, name, re.I):
        return 'swap'
    if re.fullmatch(LIQN, name, re.I):
        return 'liq'
    return 'vault'


def _taint(f):
    """names / dotted fields carrying a caller-supplied bound in f (params -> locals, fixpoint)."""
    params = f['params']
    body = f['body']
    tn = {p for p in params if BOUND.search(p)}
    fields = set()
    for p in params:
        for m in re.finditer(_V._wb(p) + r'\s*\.\s*([A-Za-z_]\w*)', body):
            if BOUND.search(m.group(1)):
                fields.add(p + '.' + m.group(1))
    hdr_struct = {p for p in params if p not in tn}

    def tainted(expr):
        if any(re.search(_V._wb(n), expr) for n in tn):
            return True
        for fd in fields:
            p, x = fd.split('.')
            if re.search(_V._wb(p) + r'\s*\.\s*' + re.escape(x) + r'(?!\w)', expr):
                return True
        return False

    assigns = list(re.finditer(r'(?<![\w.=!<>])([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*=(?!=)\s*([^;]+);', body)) + \
        [m for m in re.finditer(r'\(\s*([^()]*?)\)\s*=(?!=)\s*([^;]+);', body)]
    for _ in range(4):
        grew = False
        for m in assigns:
            lhs, rhs = m.group(1), m.group(2)
            if tainted(rhs):
                for n in _IDENT.findall(lhs):
                    if n not in tn and n not in ('uint256', 'uint', 'int256', 'memory', 'bool', 'address'):
                        tn.add(n)
                        grew = True
        if not grew:
            break
    return tainted, tn, fields, hdr_struct


def _guarded(body, tainted):
    """some require/if/assert/revert condition compares a bound-tainted value."""
    for m in _CMP.finditer(body):
        if m.group(0).startswith('revert'):
            continue
        a, e = _V.call_args(body, m.end() - 1)
        cond = body[m.end() - 1:e + 1]
        if re.search(r'[<>]', cond) and tainted(cond):
            return True
    # modifier-style deadline check: ensure(params.deadline) / checkDeadline(deadline)
    return False


def _line(ctx, f, pos):
    return ctx.text.count('\n', 0, f['body_start']) + f['body'].count('\n', 0, pos)


def _sinks(f):
    """external value-moving calls in f: (pos, name, kind, args, value_opts, recv)."""
    out = []
    body = f['body']
    for m in _CALL.finditer(body):
        recv, name, val = m.group(1).strip(), m.group(2), m.group(3) or ''
        base = re.split(r'\s*[\(\.\[]', recv)[0]
        if _NOT_RECV.match(base):
            continue
        args, _ = _V.call_args(body, m.end() - 1)
        k = _kind(name)
        if k == 'vault' and name in ('mint', 'burn') and not _POOLRECV.search(recv):
            continue                    # token mint/burn, not a pool position
        out.append((m.start(), name, k, args, val, recv))
    return out


def _is4626(name, args):
    if name in ('deposit', 'mint') and len(args) == 2:
        return bool(re.search(r'address|this|msg\.sender|receiver|recipient|to\b|_to|user|owner|account', args[1]))
    if name in ('withdraw', 'redeem') and len(args) == 3:
        return bool(re.search(r'address|this|msg\.sender|receiver|recipient|owner|account', args[1] + args[2]))
    return False


def _struct_field(body, pos, args):
    """text of the struct literals passed (inline or via a local built earlier) to the call at pos."""
    txt = ' '.join(args)
    for a in args:
        if re.fullmatch(r'[A-Za-z_]\w*', a or ''):
            for m in re.finditer(_V._wb(a) + r'\s*=\s*[^;]*?\(\s*\{([^;]*)\}\s*\)\s*;', body[:pos]):
                txt += ' ' + m.group(1)
            for m in re.finditer(_V._wb(a) + r'\s*\.\s*(\w+)\s*=\s*([^;]+);', body[:pos]):
                txt += ' %s: %s,' % (m.group(1), m.group(2))
    return txt


class _Analyzer(object):
    def __init__(self, src):
        self.ctx = _V.FileContext(src)
        self.byname = {}
        for k, f in enumerate(self.ctx.funcs):
            if f['kind'] == 'function':
                self.byname.setdefault(f['name'], []).append(k)
        self._unb = {}

    def unbounded_sink(self, k, depth=2, stack=()):
        """does function k contain a sink with no bound reaching from k's own params (or a literal-0 min)?"""
        if k in self._unb:
            return self._unb[k]
        if k in stack:
            return False
        f = self.ctx.funcs[k]
        tainted, tn, fields, _ = _taint(f)
        res = False
        if not _V._view(f):
            if not tn and not fields and not _guarded(f['body'], tainted):
                for pos, name, kind, args, val, recv in _sinks(f):
                    if kind in ('swap', 'liq') or _is4626(name, args):
                        res = True
                        break
            if not res and depth > 0:
                for g, pos, args in self.internal_calls(f):
                    if not any(tainted(a) for a in args) and self.unbounded_sink(g, depth - 1, stack + (k,)):
                        res = True
                        break
        self._unb[k] = res
        return res

    def internal_calls(self, f):
        body = f['body']
        for m in re.finditer(r'(?<![\w$.])([A-Za-z_]\w*)\s*\(', body):
            n = m.group(1)
            if n in self.byname and n != f['name']:
                args, _ = _V.call_args(body, m.end() - 1)
                for g in self.byname[n]:
                    if len(self.ctx.funcs[g]['params']) == len(args):
                        yield g, m.start(), args
                        break

    def _priced_in_callee(self, stmt, n):
        """spot value n passed to an internal callee whose matching parameter is used in a * or / expression."""
        for m in re.finditer(r'(?<![\w$.])([A-Za-z_]\w*)\s*\(', stmt):
            if m.group(1) not in self.byname:
                continue
            args, _ = _V.call_args(stmt, m.end() - 1)
            for i, a in enumerate(args):
                if not re.search(_V._wb(n), a):
                    continue
                for g in self.byname[m.group(1)]:
                    gp = self.ctx.funcs[g]['params']
                    if len(gp) == len(args) and re.search(
                            r'[*/]\s*\(?\s*' + _V._wb(gp[i]) + '|' + _V._wb(gp[i]) + r'\s*\)?\s*[*/](?!/)|mulDiv\s*\([^;]*' + _V._wb(gp[i]),
                            self.ctx.funcs[g]['body']):
                        return True
        return False

    def detect_function(self, k):
        ctx = self.ctx
        f = ctx.funcs[k]
        out = []
        if f['kind'] != 'function' or _V._view(f):
            return out
        body = f['body']
        tainted, tn, fields, _ = _taint(f)
        guarded = _guarded(body, tainted)
        sinks = _sinks(f)

        def emit(pos, pid, sub, tier):
            l0 = _line(ctx, f, pos)
            if not ctx.is_dead(l0):
                out.append(dict(line0=l0, pid=pid, sub=sub, tier=tier))

        for pos, name, kind, args, val, recv in sinks:
            st = _struct_field(body, pos, args)
            # ZERO: literal min-out
            zero = bool(re.search(r'\b(?:amountOutMin\w*|min\w*|amount\d?Min|\w*[mM]in(?:imum)?(?:Out|Amount|Received|Shares)\w*)\s*:\s*0\b', st))
            if not zero and kind in ('swap', 'liq') and any(_ZERO.fullmatch(a) for a in args[1:]):
                zero = True
            if not zero and name.lower().startswith('stake') and val and len(args) == 1 and _ZERO.fullmatch(args[0]):
                zero = True
            if zero and not guarded:
                emit(pos, 'TOD_DEFI_ZERO', 'literal_min_zero', 'B')
                continue
            # DEADLINE: deadline that never binds
            dl = re.search(r'\bdeadline\s*:\s*(block\.timestamp|now|type\s*\(\s*uint\d*\s*\)\s*\.\s*max)', st)
            if not dl and kind in ('swap', 'liq') and len(args) >= 3 and _NOWMAX.match(args[-1]):
                dl = True
            if dl:
                emit(pos, 'TOD_DEFI_DEADLINE', 'deadline_now_or_max', 'C')
            # NOBOUND / 4626
            bound_in_args = any(tainted(a) for a in args) or tainted(st)
            if not bound_in_args and not guarded:
                if kind in ('swap', 'liq') or (name in ('mint', 'burn') and _POOLRECV.search(recv)):
                    emit(pos, 'TOD_DEFI_NOBOUND', 'no_caller_bound', 'B')
                elif _is4626(name, args):
                    emit(pos, 'TOD_DEFI_4626', 'erc4626_no_min', 'C')

        # NODEADLINE: public entry with a caller min bound but no deadline, reaching a sink (here or in a callee)
        if _V._public(f) and (tn or fields) and not any(DEADLINE.search(x) for x in list(tn) + list(fields) + f['params']) \
                and not re.search(r'\b(?:ensure|checkDeadline|deadline)\b', f['header']):
            first = sinks[0][0] if sinks else None
            if first is None:
                for g, pos, args in self.internal_calls(f):
                    if _sinks(ctx.funcs[g]):
                        first = pos
                        break
            if first is not None:
                emit(first, 'TOD_DEFI_NODEADLINE', 'min_but_no_deadline', 'C')

        # internal callees: literal 0 / now / max into a bound-named parameter; unbounded sink below
        for g, pos, args in self.internal_calls(f):
            gp = ctx.funcs[g]['params']
            hit = False
            for i, a in enumerate(args):
                if i < len(gp) and BOUND.search(gp[i]):
                    if _ZERO.fullmatch(a) and not DEADLINE.search(gp[i]):
                        emit(pos, 'TOD_DEFI_ZERO', 'callee_min_zero', 'B')
                        hit = True
                        break
                    if DEADLINE.search(gp[i]) and _NOWMAX.match(a):
                        emit(pos, 'TOD_DEFI_DEADLINE', 'callee_deadline_now', 'C')
                        hit = True
                        break
            if hit:
                continue
            if not any(tainted(a) for a in args) and not guarded and self.unbounded_sink(g, 1, (k,)):
                emit(pos, 'TOD_DEFI_CALLEE', 'unbounded_sink_in_callee', 'C')

        # ERC4626 entry without a min parameter
        if _V._public(f) and f['name'] in ('deposit', 'mint', 'withdraw', 'redeem') and not tn and not fields and \
                len(f['params']) in (2, 3) and re.search(r'\b(?:preview\w+|convertTo\w+|totalAssets)\s*\(', body):
            m = re.search(r'\b(?:preview\w+|convertTo\w+|totalAssets)\s*\(', body)
            emit(m.start(), 'TOD_DEFI_4626ENTRY', 'erc4626_entry_no_min', 'C')

        # SPOT: spot value used for pricing
        spot_vars = {}
        for m in re.finditer(r'(?<![\w.])(?:[A-Za-z_]\w*\s+)?(?:memory\s+)?([A-Za-z_]\w*|\([^()=;]*\))\s*=(?!=)\s*([^;]+);', body):
            rhs = m.group(2)
            if _SPOT.search(rhs) and not re.search(r'balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)\s*-|-\s*[^;]*balanceOf\s*\(\s*address\s*\(\s*this', rhs):
                for n in _IDENT.findall(m.group(1)):
                    if n not in ('uint256', 'uint', 'uint112', 'uint32', 'memory'):
                        spot_vars[n] = m.start()
        for n, p0 in spot_vars.items():
            rest = body[p0:]
            if re.search(r'balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)\s*-\s*' + re.escape(n) + r'\b|' + _V._wb(n) + r'\s*-\s*[^;]*balanceOf\s*\(\s*address\s*\(\s*this', rest) \
                    or re.search(r'before|prev|start|initial|old', n, re.I):
                continue                # balance delta, not a price
            for u in re.finditer(r'[^;{}]*' + _V._wb(n) + r'[^;{}]*;', rest[1:]):
                stmt = u.group(0)
                if re.search(r'^\s*(?:return|emit)\b', stmt) or re.search(r'(?:uint\d*|int\d*)\s+' + re.escape(n) + r'\b', stmt):
                    continue
                at = p0 + 1 + u.start() + len(stmt) - len(stmt.lstrip())
                if re.search(r'[*/](?!/)|mulDiv|\.mul\s*\(|\.div\s*\(', stmt) and not re.search(r'\bmin\s*\(', stmt):
                    emit(at, 'TOD_DEFI_SPOT', 'spot_pricing', 'B')
                    break
                if self._priced_in_callee(stmt, n):
                    emit(at, 'TOD_DEFI_SPOT', 'spot_pricing_in_callee', 'B')
                    break
        for m in re.finditer(r'[^;{}]*' + _SPOT.pattern + r'[^;{}]*;', body):
            stmt = m.group(0)
            sp = '(?:' + _SPOT.pattern + ')'
            if re.search(r'[*/](?!/)[^;]*' + sp + '|' + sp + r'[^;]*?\)\s*[*/](?!/)|mulDiv\s*\([^;]*' + sp, stmt) \
                    and not re.search(r'^\s*(?:return|emit)\b', stmt):
                emit(m.start() + len(stmt) - len(stmt.lstrip()), 'TOD_DEFI_SPOT', 'spot_pricing_inline', 'B')
        return out


def detect_file(file_source, force=False):
    if not (force or enabled()):
        return []
    try:
        an = _Analyzer(file_source)
    except Exception:
        return []
    if an.ctx.is_test:
        return []
    raw = (file_source or '').split('\n')
    out = []
    for k, f in enumerate(an.ctx.funcs):
        try:
            got = an.detect_function(k)
        except Exception:
            continue
        seen = set()
        for g in got:
            key = (g['line0'], g['pid'])
            if key in seen:
                continue
            seen.add(key)
            g['func'] = f['name']
            g['func_line0'] = f['line0']
            g['code'] = raw[g['line0']].strip() if g['line0'] < len(raw) else ''
            out.append(g)
    return out
