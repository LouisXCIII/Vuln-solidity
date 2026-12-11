"""ret_v12.py - UnusedReturn (SWC-104): widen WHICH calls are examined, keep the discard analysis.

Why this exists. `EXC_007` in vulnerability_analyzer.py is already built the right way round - the way Wake's
unchecked_return_value.py is - and it already carries the refinement Securify2's unhandled-exception.dl asks for:
it strips if/while conditions, skips return/require/assert/emit/revert/throw, and for
`(bool ok, ) = x.call(..)` / `bool ok = x.send(v)` it only treats the call as checked when that variable is
actually tested later (`_return_value_checked`). Its analysis is not the problem.

The problem is one line, vulnerability_analyzer.py:841:

    _LOWLEVEL_CALL_RE = re.compile(r'\\.\\s*(?:send|call|delegatecall|callcode)\\b\\s*(?=[\\.\\(\\{;])')

Four method names. That is the whole of the measured gap: EXC_007 scores recall 0.761 on SmartBugs-curated and
0.010 on DAppSCAN, because SWC-104 in modern code is a discarded ERC-20 / Compound / vault return value, not a
discarded `.send`. `RET_001` covers three ERC-20 names with a single regex (so it has none of EXC_007's statement
analysis) and `RET_002` only matches the `IFoo(x).m()` cast form.

Vocabulary, taken from the DAppSCAN *dev* split only. md5('ret|'+audit) % 5 < 3 -> dev (81 positives, 42 audits),
else hold (22 positives, 12 audits); only dev was read. Of its 32 misses, the discarded calls were:
  deposit 4, safeApprove 3, transferFrom 2, safeIncreaseAllowance 2, queueTransaction 2, executeTransaction 1,
  safeTransferFrom 1, redeem 1, safeTransfer 1, collectRewardToken 1, swapExactTokensForTokens 1, mint 1,
  depositToken 1, execute 1
i.e. Compound error-code returns (mint/redeem), vault methods (deposit/withdraw/redeem), router swaps, timelock
queue/execute - an open-ended set. Note that safeApprove / safeTransfer / safeIncreaseAllowance return VOID: those
annotations are a label-definition mismatch (the auditor flagged a deprecated call, not an unchecked return), the
same kind of mismatch as the 23/53 guarded AccessControl cases. They are excluded here by definition.

So two candidates are measured against each other, because enumerating names is what failed and inverting costs
precision:
  RET_V12_NAMED - the measured vocabulary, plus the ERC-20 and low-level names
  RET_V12_ANY   - ANY discarded call on a receiver that is not `this`, minus a void-returning deny list
Whichever earns it on the hold splits is kept; see KEEP at the bottom.
"""
import re

# ---- statement splitting ------------------------------------------------------------------------------------
def statements(body):
    """-> [(rel_line, statement_text)] for every top-level statement. Comments must already be blanked."""
    out, buf, depth, line, start = [], [], 0, 0, 0
    for ch in body:
        if ch == '\n':
            line += 1
        if ch in '([':
            depth += 1
        elif ch in ')]':
            depth -= 1
        if ch == ';' and depth <= 0:
            out.append((start, ''.join(buf)))
            buf, start = [], line
            continue
        if ch in '{}' and depth <= 0:
            out.append((start, ''.join(buf)))
            buf, start = [], line
            continue
        if not buf or not ''.join(buf).strip():
            # G63: the statement's line is that of its FIRST NON-BLANK character. Setting it on the first
            # character after the delimiter put it on the newline/indent - so a statement preceded by a blank
            # or comment line (blanked by the cleaner) was reported on that blank line, and the pipeline's
            # FIX_V3 then dropped the anchor as 'on a comment'. Measured: 32% / 31% / 94% of RET_V12_NAMED
            # findings lost on DAppSCAN / Salzano / SmartBugs (SmartBugs puts `// <yes> <report>` above the bug).
            start = line
        buf.append(ch)
    if buf:
        out.append((start, ''.join(buf)))
    return out


LEAD_SKIP = re.compile(r'^\s*(?:return|require|assert|emit|revert|throw|if|while|for|else|do|try|catch|'
                       r'function|modifier|constructor|unchecked|assembly)\b')
ASSIGN_TUP = re.compile(r'^\s*\(\s*(?:bool\s+)?([A-Za-z_]\w*)?\s*,[^)]*\)\s*=(?!=)\s*')
ASSIGN_ONE = re.compile(r'^\s*(?:(?:bool|uint\d*|int\d*|bytes\d*|var)\s+)?([A-Za-z_]\w*)\s*=(?!=)\s*')
# the statement must be exactly a call on a receiver: RECV.METHOD(ARGS)
CALL_ONLY = re.compile(r'^\s*([A-Za-z_]\w*[\w\.\[\]\(\)\s]*?)\.\s*([A-Za-z_]\w*)\s*'
                       r'(?:\{[^{}]*\}\s*)?(?:\.\s*(?:value|gas)\s*\([^()]*\)\s*)*\(.*\)\s*$', re.S)
CHECKED = re.compile(r'(?:require|assert|if|while|revert)\s*\([^;{}]{0,300}?(?<![\w.])%s(?![\w])'
                     r'|(?<![\w.])%s\s*(?:==|!=|&&|\|\|)'
                     r'|(?:&&|\|\||!)\s*(?<![\w.])%s(?![\w])'
                     r'|return\s[^;]{0,200}?(?<![\w.])%s(?![\w])')


def flag_checked(var, body):
    """Is `var` (holding a call result) actually tested anywhere in the body? Mirrors EXC_007's rule."""
    if not var:
        return False
    v = re.escape(var)
    return bool(re.search(CHECKED.pattern % (v, v, v, v), body))


# ---- vocabulary --------------------------------------------------------------------------------------------
LOWLEVEL = {'send', 'call', 'delegatecall', 'callcode', 'staticcall'}
ERC20 = {'transferFrom', 'approve', 'increaseAllowance', 'decreaseAllowance'}
# measured on the dev split; Compound returns an error CODE, vaults return shares, routers return amounts
MEASURED = {'mint', 'redeem', 'redeemUnderlying', 'borrow', 'repayBorrow', 'repayBorrowBehalf',
            'enterMarkets', 'exitMarket', 'liquidateBorrow',
            'deposit', 'withdraw', 'depositToken', 'withdrawToken',
            'queueTransaction', 'executeTransaction', 'cancelTransaction', 'execute',
            'swapExactTokensForTokens', 'swapTokensForExactTokens', 'swapExactETHForTokens',
            'swapExactTokensForETH', 'swapTokensForExactETH', 'swapExactTokensForTokensSupportingFeeOnTransferTokens',
            'collectRewardToken', 'harvest', 'claim', 'claimRewards'}
# return void by definition: flagging them would be wrong whatever the annotation says
VOID = {'safeTransfer', 'safeTransferFrom', 'safeApprove', 'safeIncreaseAllowance', 'safeDecreaseAllowance',
        'safeMint', 'safeBatchTransferFrom', 'sendValue', 'push', 'pop', 'selfdestruct', 'suicide',
        'revert', 'require', 'assert', 'emit', 'delete', 'insert', 'remove', 'add', 'sub',
        '_mint', '_burn', '_transfer', '_approve', 'renounceOwnership', 'transferOwnership'}
THIS_RECV = re.compile(r'^\s*(?:this|super)\s*$|^\s*address\s*\(\s*this\s*\)\s*$')


def _discarded_calls(body):
    """-> [(rel_line, method, receiver)] for every statement whose only content is a call whose value is dropped."""
    out = []
    for ln, st in statements(body):
        if not st.strip() or LEAD_SKIP.search(st):
            continue
        var = None
        m = ASSIGN_TUP.match(st) or ASSIGN_ONE.match(st)
        if m:
            var, st = m.group(1), st[m.end():]
            if flag_checked(var, body):
                continue                      # assigned AND tested -> handled, as EXC_007 already does
        c = CALL_ONLY.match(st)
        if not c:
            continue                          # part of a larger expression, or not a call at all
        recv, meth = c.group(1).strip(), c.group(2)
        if THIS_RECV.match(recv):
            continue
        out.append((ln, meth, recv))
    return out


# `x.transfer(v)` with ONE argument is a native ETH send: it returns nothing and reverts on failure, so it is not
# SWC-104. Only the two-argument ERC-20 form is. RET_001 encodes the same distinction with a lookahead.
ERC20_TRANSFER = re.compile(r'\.\s*transfer\s*\([^;]*,')


def _anchors_all(body):
    """-> [(pid, rel_line)] for BOTH variants, so measure_cls_v11.py can compare them."""
    out = []
    for ln, meth, _recv in _discarded_calls(body):
        if meth in VOID:
            continue
        named = meth in LOWLEVEL or meth in ERC20 or meth in MEASURED
        if meth == 'transfer':
            seg = '\n'.join(body.split('\n')[ln:ln + 4])
            named = bool(ERC20_TRANSFER.search(seg))
        if named:
            out.append(('RET_V12_NAMED', ln))
        out.append(('RET_V12_ANY', ln))
    return out


def fires(body):
    return {pid for pid, _l in _anchors_all(body)}


def anchors(body):
    """-> [(pid, rel_line)] for the KEPT rules only. This is what the analyzer emits, so it must be filtered:
    RET_V12_ANY was measured and dropped (incremental lift 1.6), and must not reach the anchor set."""
    return [(pid, ln) for pid, ln in _anchors_all(body) if pid in KEEP]


# --- measured outcome ---------------------------------------------------------------------------------------
# dev 81 pos / 13,253 neg; hold 22 / 7,781; salzano 355 / 42,277.
#
#   rule             dev rec / lift    hold rec / lift   salzano rec / lift / prec   verdict
#   RET_V12_NAMED    .778 / 23.1       .773 / 23.1       .915 / 56.1 / 0.320         KEEP: lift identical dev->hold
#   RET_V12_ANY      .802 /  6.4       .909 /  7.3       .932 / 14.3 / 0.108         DROP: incremental lift 1.6
#
# ANY buys 3 more cases on the hold split than NAMED, but takes fpr from 0.043 to 0.127: incremental lift
# 0.136/0.084 = 1.6, barely above chance. Enumerating names is supposed to be the thing that fails, and on an
# open-ended vocabulary it eventually will - but measured here, the inverted form costs 4x the precision.
#
# Union with the v10 anchors, NAMED only:
#
#   split          npos  L1(v10)  L1(v11only)  L1(union)  +cases   fpr v10 -> union
#   dev              81    0.605        0.778      0.790      15    0.0390 -> 0.0491
#   hold             22    0.500        0.773      0.773       6    0.0303 -> 0.0428
#   salzano_hold    355    0.949        0.915      0.949       0    0.0139 -> 0.0167
#
# +6 of 22 on the never-inspected hold split for a 1.4x rise in the negative-pool rate - the best trade of any
# rule added this round (AccessControl cost 4.6x for its gain). Salzano does not move because RET_001 already
# reaches 0.949 on that corpus; the gain is specifically on audited DApp code.
KEEP = frozenset({'RET_V12_NAMED'})


def fires_kept(body):
    return fires(body) & KEEP
