r"""tod_v15.py - TOD_V15_SPOT_BOUND: the slippage bound computed from a same-transaction spot quote.

THE MECHANISM
-------------
A swap is protected by a bound the CALLER chose before the transaction entered the mempool. The
shape this rule catches computes that bound inside the transaction instead, from the pool itself:

    uint[] memory amounts = router.getAmountsOut(amountIn, path);       // spot quote
    uint amountOut = amounts[amounts.length - 1];
    router.swapExactTokensForTokens(amountIn, amountOut.mul(f).div(1000), path, to, deadline);
                                            ^^^^^^^^^^^^^^^^^^^^^^^^^^ the "protection"

A sandwicher moves the pool in the same block BEFORE this transaction. `getAmountsOut` then returns
the price the attacker chose, the bound is computed from it, and the swap executes at the moved
price inside a bound that moved with it. The slippage factor is a percentage of a number the
attacker picked, so it limits nothing. The contract reads as if it were protected, which is why
this survives review: the parameter named `_slippageFactor` IS caller-supplied, so the existing
TOD_DEFI_NOBOUND - "no caller bound reaches the call" - deliberately treats the call as bounded.
This rule is the complement of that one: a bound exists, and it is worthless.

WHAT GROUNDS IT, AND WHAT DOES NOT
----------------------------------
SWC-114 (https://swcregistry.io/docs/SWC-114/, read 2026-12-10) is the right taxonomy entry -
"A race condition vulnerability occurs when code depends on the order of the transactions submitted
to it" - but its worked example and its remediation ("a commit reveal hash scheme") are about reward
submission and the ERC-20 approve race. It says nothing about AMM quotes, so it supports the CLASS
and not this pattern. Slither has no detector for front-running, transaction-order dependence or
slippage at all: the whole detector list was read (crytic/slither wiki, Detector-Documentation,
2026-12-10) and the nearest name, `out-of-order-retryable`, is about Arbitrum retryable tickets. The
three sources that would state the pattern itself (the Consensys front-running page, dacian.me's
slippage taxonomy, Solodit's finding index) could not be fetched in this session. So this rule is
NOT grounded in a published rule; it is grounded in the four code families below, read one by one.

MEASURED BEFORE BEING WRITTEN (DAppSCAN, the only corpus where the shape exists at all)
--------------------------------------------------------------------------------------
Opportunity first, because a number from a corpus without the shape means nothing:

    corpus              files   functions in quote-bearing files   a spot quote in a local
    cve_sources           820                                468                         0
    cve_neg_sources       774                                435                         0
    smartbugs-curated     143                                  0                         0
    salzano              2181                                526                         0
    dappscan            21452                              22078                       838

cve_v1, Salzano and SmartBugs-curated hold NO instance of the shape - no AMM router call reaches a
local in any of them - so they can neither confirm nor refute this rule, and they also cost it
nothing. Everything below is DAppSCAN.

On the annotated clean subset (82 TOD-annotated functions, 19155 without a TOD annotation):

    predicate                                        annotated      not annotated     lift
    a spot quote reaches a local                      6 / 82          100 / 19155      12.9
    + it is used as a bound of a swap call            3 / 82            2 / 19155     322.8

Over the WHOLE of DAppSCAN the rule fires 9 times, in 4 families, every one read by hand:

    yearn Controller.yearn        3 files   `getExpectedReturn` -> `_expected` -> OneSplitAudit.swap minReturn
    StratX2_PCS._safeSwap         2 files   `getAmountsOut` -> amounts[last] -> minOut * slippageFactor / 1000
    MarketImpl.merketSell/Buy     1 file    `getAmountsOut` -> amountOutMin = q * (1e18 - tol) / 1e18
    LuckyChip Dice._calculateRewards 2 files `getAmountsOut(..)[1]` -> minOut = q.mul(5).div(10)

Three of the nine carry DAppSCAN's own SWC-114 annotation (StratX2_PCS._safeSwap, MarketImpl x2).
Two of the nine are the 2 "not annotated" firings above, and on reading they are the same pattern,
unannotated - which is a judgement of mine about my own rule's output, not an independent label.
MarketImpl's two are already caught by TOD_DEFI_SPOT, so the rule's measured gain is ONE function.

WHY THE TWO EXCLUSIONS ARE NOT TUNING
-------------------------------------
Each removes a shape in which the quote is provably not the bound:

  1. A caller parameter is COMPARED against the quote-derived value - `require(amountOut >=
     amountOutMin)` with `amountOutMin` a parameter. Then the quote is the real output and the
     caller's own number decides whether to accept it, which is correct practice.
     Removed: UniswapSingleEthRouter.swapExactETHForTokens / swapExactTokensForETH.
  2. The quote-derived value must be SCALED (* / mul div mulDiv) or NAMED as a bound. Passed
     unscaled and unnamed it is an amount, not a bound: `pair.swap(amount0Out, amount1Out, to,
     data)` has no bound parameter at all, so a quote reaching it is TOD_DEFI_NOBOUND's finding and
     not this one. Removed: `UniswapV2Router02._swapSupportingFeeOnTransferTokens`, verbatim in
     MdexRouter, PancakeRouter, PancakeRouterV2, WaultSwapRouter and SpiritRouter - one canonical
     router internal whose bound is enforced by its public wrapper, five times over.

ONE GUARD THAT COST A TRUE POSITIVE, RECORDED BECAUSE IT WAS WRONG
------------------------------------------------------------------
The first version refused any right-hand side containing a subtraction, reasoning that a difference
of two reads is a balance delta rather than a price. It is - but `amounts[amounts.length.sub(1)]` is
an INDEX, and that is how every caller reads a Uniswap `getAmountsOut` result. The guard took the
gold case this rule exists for, and the predicate measured 0 of 82. The delta family is excluded by
a different and correct condition: the propagation step accepts EXACTLY ONE tainted source, so
`_amount = _after.sub(_before)` (two) is refused while `amounts[amounts.length.sub(1)]` (one) is
not. That one condition removed all 11 balance-delta firings on DAppSCAN.

Flag: RULES_TOD_V15=1 (default off).  Interface: anchors(body) -> [(pid, rel_line)].
"""
import re

_IDENT = re.compile(r'[A-Za-z_]\w*')

# A quote is a read of the pool's own CURRENT state, or a router's view of it, in this transaction.
# latestAnswer / latestRoundData are here because a Chainlink round read is equally a spot read when
# its value becomes the bound; they are not in the swap-sink list.
QUOTE = re.compile(r'\.\s*(?:getAmountsOut|getAmountsIn|getAmountOut|getAmountIn|get_dy\w*|get_dx\w*|'
                   r'getReserves|slot0|getSpotPrice|getExpectedReturn|quote|calcSwap\w*|'
                   r'getAmountOutMin\w*|consult|latestAnswer)\s*\(')
SWAPN = (r'swap\w*|exchange\w*|exact(?:Input|Output)\w*|sell\w*|buy\w*|trade\w*|zap\w*|'
         r'addLiquidity\w*|removeLiquidity\w*|increaseLiquidity|decreaseLiquidity|'
         r'depositLiquidity|withdrawLiquidity|joinPool|exitPool')
SWAPCALL = re.compile(r'\.\s*(?:' + SWAPN + r')\s*(?:\{[^{}]*\})?\s*\(')
BOUND = re.compile(r'min|max|slippage|expect|limit|worst|threshold|toleran|least|atmost', re.I)
SCALED = re.compile(r'[*/](?!/)|\.\s*mul\s*\(|\.\s*div\s*\(|mulDiv')
# `type name = rhs;` or `name = rhs;`, including `uint[] memory xs = ...` and tuple destructuring.
ASSIGN = re.compile(r'(?<![\w.])(?:[A-Za-z_][\w\[\]]*\s+)?(?:memory\s+|storage\s+|calldata\s+)?'
                    r'([A-Za-z_]\w*|\([^()=;]*\))\s*=(?!=)\s*([^;]+);')
CHK = re.compile(r'\b(?:require|assert)\s*\(([^;]*?)\)\s*;|\bif\s*\(([^;{]*?)\)')
TYPEWORD = frozenset(('uint', 'uint8', 'uint16', 'uint32', 'uint64', 'uint112', 'uint128', 'uint256',
                      'int', 'int24', 'int128', 'int256', 'bool', 'address', 'bytes32', 'bytes',
                      'string', 'memory', 'storage', 'calldata', 'var'))


def _match_close(text, i, op='(', cl=')'):
    d = 0
    while i < len(text):
        if text[i] == op:
            d += 1
        elif text[i] == cl:
            d -= 1
            if d == 0:
                return i
        i += 1
    return -1


def _params(body):
    """parameter names of the function whose source `body` is; () when the header cannot be read."""
    m = re.search(r'\bfunction\b[^(]*\(', body)
    if not m:
        return ()
    e = _match_close(body, m.end() - 1)
    if e < 0:
        return ()
    out = []
    for piece in body[m.end():e].split(','):
        toks = _IDENT.findall(piece)
        if toks:
            out.append(toks[-1])
    return tuple(out)


def _call_args(text, open_paren):
    e = _match_close(text, open_paren)
    if e < 0:
        return []
    out, depth, cur = [], 0, ''
    for ch in text[open_paren + 1:e]:
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth -= 1
        if ch == ',' and depth == 0:
            out.append(cur.strip())
            cur = ''
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def quoted_locals(body):
    """-> {name: position} locals carrying a spot quote, one projection step, exactly one source."""
    t = {}
    for m in ASSIGN.finditer(body):
        if QUOTE.search(m.group(2)):
            for n in _IDENT.findall(m.group(1)):
                if n not in TYPEWORD:
                    t[n] = m.start()
    if not t:
        return t
    for m in ASSIGN.finditer(body):
        rhs = m.group(2)
        if QUOTE.search(rhs):
            continue
        hit = set(_IDENT.findall(rhs)) & set(t)
        if len(hit) != 1:
            continue        # two tainted sources in one expression is a difference, not a projection
        for n in _IDENT.findall(m.group(1)):
            if n not in TYPEWORD and n not in t:
                t[n] = m.start()
    return t


def bound_checked(body, params, t):
    """a caller parameter is compared against a quote-derived value: require(amountOut >= minOut)."""
    pb = [p for p in params if BOUND.search(p)]
    if not pb:
        return False
    for m in CHK.finditer(body):
        ns = set(_IDENT.findall(m.group(1) or m.group(2) or ''))
        if (ns & set(t)) and (ns & set(pb)):
            return True
    return False


def anchors(body, src=None):
    if not body or not QUOTE.search(body) or not SWAPCALL.search(body):
        return []
    t = quoted_locals(body)
    if not t or bound_checked(body, _params(body), t):
        return []
    for m in SWAPCALL.finditer(body):
        for i, a in enumerate(_call_args(body, m.end() - 1)):
            if i == 0:
                continue                       # argument 0 is the amount in, never the bound
            names = set(_IDENT.findall(a)) & set(t)
            if not names:
                continue
            n = sorted(names)[0]
            if t[n] >= m.start():
                continue                       # the quote is read after this call
            if SCALED.search(a) or BOUND.search(n):
                return [('TOD_V15_SPOT_BOUND', body.count('\n', 0, m.start()))]
    return []


KEEP = frozenset({'TOD_V15_SPOT_BOUND'})
