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
the price the attacker chose, the bound is computed from it, and the swap executes at the moved price
inside a bound that moved with it.

State the claim exactly, because the literature does not support the stronger version (see below). A
slippage bound does not prevent a sandwich; it caps how much the attacker can take, and that cap is
what the victim fixes when it chooses the bound AGAINST A KNOWN STATE - the state at submission time.
Computing the bound from a quote read during execution removes the thing the cap was pinned to: the
percentage is now a percentage of whatever price the attacker set, so the cap stops being a quantity
the victim chose and becomes one the attacker chooses. The bound still binds; it binds to nothing the
victim knows.

The contract reads as if it were protected, which is why this survives review: the parameter named
`_slippageFactor` IS caller-supplied, so the existing TOD_DEFI_NOBOUND - "no caller bound reaches the
call" - deliberately treats the call as bounded. This rule is the complement of that one.

WHAT GROUNDS IT
---------------
The pattern has an industry name - **"on-chain slippage calculation"** - and is reported repeatedly
as Medium or High severity across independent Code4rena contests. Verified against the GitHub API on
2026-12-10 (`gh api -X GET search/issues -f q='is:issue "on-chain slippage" org:code-423n4'`, 35
hits; `"onchain slippage"`, 8). The clearest is goodentry 2023-08 issue 308, whose quoted code is
this rule's shape character for character:

    swapExactTokensForTokens(
        amount,
        getTargetAmountFromOracle(oracle, path[0], amount, path[1]) * 99 / 100, // allow 1% slippage
        path,
        address(this),
        block.timestamp
      );

  "On-Chain Slippage calculation is subjected to manipulation with sandwichAttacks" ... Assessed
  type: MEV. Recommendation: "Pass the slippage and deadline as function params".
  - https://github.com/code-423n4/2023-08-goodentry-findings/issues/308  (3 High Risk, dup of 120)

That recommendation is exactly the discriminator this rule uses: a bound that arrives as a parameter
and is compared is the fix, so it is also the exclusion.

  - tapioca 2023-07 issue 163, **2 Med Risk, primary issue, SELECTED FOR REPORT as M-89**: "all
    deposit and withdraw function in Convex and Curve native(WETH) LP Strategy, apply slippage on
    internal pricing; which call real-time on chain price from Curve directly and subject to MEV".
    Its walk-through is the mechanism: a searcher "bundle this transaction by first dumping some ETH
    into tricrypto", then "add_liquidity would call calcWETHToLP to fetch the latest conversion
    rate ... Since there is a frontrun swap" the rate is the one the attacker set.
  - tapioca 2023-07 issue 1219, dup of 163: "Onchain slippage calculation is same as Zero slippage
    and doest not protect against frontrunning" - the thesis of this rule, in a warden's own words.
  - juicebox 2023-05 issue 7, **3 High Risk, primary issue**: "On-chain slippage calculation can be
    manipulated and lead to MEV / sandwich attacks".
  - noya 2024-04 issues 406 / 588 / 946 / 1276, one group: "On-chain slippage calculation can be
    manipulated", "Onchain calculation of `minAmountOut` for swap can lead to slippage loss or
    denial of service", "Generic swap handler depends on oracle for determining slippage parameter".
  - noya 2024-04 issue 266, **satisfactory**: users "being forced on-chain calculated slippaged
    amount".
  - dopex 2023-08 issue 2203: "Calculating slippage from price oracle is not accurate".

Stated against the rule: many of these carry C4's `unsatisfactory` or `downgraded by judge` label,
which is its bar for the published report rather than a rejection of the bug; the one selected for a
report is tapioca M-89 at Medium. Only code-423n4 was searched - Sherlock, Trail of Bits and
OpenZeppelin were not.

WHERE THIS SITS IN THE LITERATURE
---------------------------------
The attack is an INSERTION attack in the SoK taxonomy (Eskandari, Moosavi, Clark, FC 2019,
arXiv:1902.05164): "we distinguish three cases: displacement, insertion, and suppression attacks",
insertion being the one where "the state of the contract is changed and she needs Alice's original
function to run on this modified state". Torres, Camino, State (arXiv:2102.03347) name it: insertion
is "also sometimes called a sandwich attack", and "the transaction T_V must execute successfully as
T_A2 depends on the execution of T_V". Eskandari et al. on DEXes: they "are generally vulnerable to
front-running attacks following a displacement or insertion template".

It is not a theoretical class. Torres et al. measured, over 11M blocks: "We identify a total of
199,725 attacks, 1,580 attacker accounts, 526 bots, and over 18.41M USD profit."

The mechanism is stated most precisely by Zhou, Qin, Torres, Le, Gervais (arXiv:2009.14021),
"High-Frequency Trading on Decentralized On-Chain Exchanges". Its Figure 3 caption is this rule in
one line: **"Transaction T_V specifies its slippage protection based on the AMM state of block N."**
The bound is pinned to a state the victim can see. Their other relevant sentences:

  "Price slippage is the change in the price of an asset during a trade."
  "the adversary can only withdraw a limited amount of liquidity without triggering the slippage
   protection on victim's transaction"
  "because the adversary must satisfy the victim's slippage limit"
  "The optimal adversarial revenue, however, depends on the slippage protection setting."
  "VV purchases 100 ETH with 15,223.02 SAI without triggering a 0.5% slippage protection as a result
   of AA's front-running transaction."
  "If the DEX is used securely (i.e. under a low or zero price slippage), trades are likely to fail
   under high transaction volume; and an adversarial trader may profit otherwise."

AND WHAT THE LITERATURE DOES NOT SAY
------------------------------------
**No paper read says a slippage bound fails to protect against sandwiching, and this rule must not be
cited as if one did.** Zhou et al. is the only one of the four that relates slippage to sandwiches at
all, and what it shows is narrower: the bound caps the adversary's input and profit, the adversary
"must satisfy" it, and sandwiches nevertheless succeeded under the 0.5% default in their experiments.
Their zero-slippage proposal is a failure mode, not a defence - the victim's trade reverts if
front-run. The earlier draft of this module claimed the bound "limits nothing" and "is worthless";
that was my wording, not the literature's, and it is corrected above. Daian et al. (arXiv:1904.05234)
contributes the vocabulary - priority gas auctions, "value that is extractable by miners directly
from smart contracts" - but is about arbitrage, not sandwiching.

WHAT DOES NOT GROUND IT
-----------------------
SWC-114 (https://swcregistry.io/docs/SWC-114/, read 2026-12-10) supports the CLASS - "A race
condition vulnerability occurs when code depends on the order of the transactions submitted to it" -
but its worked example and its remediation ("a commit reveal hash scheme") are about reward
submission and the ERC-20 approve race, so it does not state this pattern. Slither has no detector
for front-running, transaction order dependence or slippage: the whole detector list was read
(crytic/slither wiki, Detector-Documentation, 2026-12-10) and the nearest name,
`out-of-order-retryable`, is about Arbitrum retryable tickets.

A LIMITATION, MEASURED RATHER THAN GUESSED
------------------------------------------
Three of the findings above reach the quote through a form QUOTE does not list: Curve's
`calc_token_amount` / `calcWETHToLP` (tapioca M-89), an oracle wrapper `_priceOracle.getValue()`
(noya 406), and an INTERNAL call `getTargetAmountFromOracle(...)` (goodentry 308). Each was added to
QUOTE and measured on DAppSCAN, and all three changed **nothing** - 5 fires before and after, no new
function reached:

    QUOTE variant                              fires   new functions
    as shipped                                     5               -
    + calc_token_amount / calcWETHToLP             5               0
    + .getValue / .getTargetAmount*                5               0
    + internal get*FromOracle                      5               0

So the oracle-wrapper and Curve-LP routes are a known blind spot of this rule, with no instance in
any corpus here to justify widening for. `getValue` in particular is a generic name; it is left out
until a corpus shows a case rather than added on the strength of a finding in another codebase.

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
