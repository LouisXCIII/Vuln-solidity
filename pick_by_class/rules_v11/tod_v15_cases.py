"""Cases for TOD_V15_SPOT_BOUND. Each predicate is called directly, never through anchors(), so a
raised exception shows as an error instead of being swallowed into "no anchor".

Run: python3 -I pick_by_class/rules_v11/tod_v15_cases.py
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tod_v15 as T

def F(body):            # the whole rule
    return [p for p, _ in T.anchors(body)]

# ---------------------------------------------------------------- the four read families (must fire)
STRATX2 = '''function _safeSwap(address _uniRouterAddress, uint256 _amountIn, uint256 _slippageFactor,
        address[] memory _path, address _to, uint256 _deadline) internal virtual {
    uint256[] memory amounts = IPancakeRouter02(_uniRouterAddress).getAmountsOut(_amountIn, _path);
    uint256 amountOut = amounts[amounts.length.sub(1)];
    IPancakeRouter02(_uniRouterAddress).swapExactTokensForTokensSupportingFeeOnTransferTokens(
        _amountIn, amountOut.mul(_slippageFactor).div(1000), _path, _to, _deadline);
}'''
MARKETIMPL = '''function merketSell(address srcToken, uint256 amountIn, uint256 slippageTolerrance) external {
    uint256[] memory amounts;
    uint256 amountOutMin;
    amounts = router.getAmountsOut(amountIn, path);
    amountOutMin = (amounts[amounts.length - 1] * (1e18 - slippageTolerrance)) / 1e18;
    amounts = router.swapExactTokensForETH(amountIn, amountOutMin, path, beneficiary, deadline);
}'''
DICE = '''function _calculateRewards(uint256 epoch) internal {
    uint256 amountOut = swapRouter.getAmountsOut(round.burnAmount, path)[1];
    uint256 lcAmount = swapRouter.swapExactTokensForTokens(round.burnAmount, amountOut.mul(5).div(10),
        path, address(this), block.timestamp + (5 minutes))[1];
}'''
YEARN = '''function yearn(address _strategy, address _token, uint parts) public {
    uint[] memory _distribution;
    uint _expected;
    (_expected, _distribution) = OneSplitAudit(onesplit).getExpectedReturn(_token, _want, _amount, parts, 0);
    OneSplitAudit(onesplit).swap(_token, _want, _amount, _expected, _distribution, 0);
}'''
# the quote in the argument itself, with no local at all, must still fire when it is scaled
INLINE = '''function zap(uint256 amountIn) external {
    uint256 q = router.getAmountsOut(amountIn, path)[1];
    router.swapExactTokensForTokens(amountIn, q * 95 / 100, path, msg.sender, block.timestamp);
}'''
# curve shape
CURVE = '''function sell(uint256 dx) external {
    uint256 dy = pool.get_dy(0, 1, dx);
    pool.exchange(0, 1, dx, dy * 99 / 100);
}'''

# ---------------------------------------------------------------- must NOT fire
# 1. the caller's own bound is checked against the quote: correct practice
ROUTER_CHECKED = '''function swapExactETHForTokens(uint amountOutMin, address to) external payable returns (uint amountOut) {
    (uint reservesETH, uint reservesOther, bool isETH0) = _getReserves();
    uint amountIn = msg.value;
    amountOut = UniswapV2Library.getAmountOut(amountIn, reservesETH, reservesOther);
    require(amountOut >= amountOutMin, "insufficient output");
    (uint amount0Out, uint amount1Out) = isETH0 ? (uint(0), amountOut) : (amountOut, uint(0));
    PAIR.swap(amount0Out, amount1Out, to, new bytes(0));
}'''
# 2. the raw AMM primitive: no bound parameter exists, so the quote is an amount, not a bound
ROUTER_INTERNAL = '''function _swapSupportingFeeOnTransferTokens(address[] memory path, address _to) internal virtual {
    for (uint i; i < path.length - 1; i++) {
        (uint reserve0, uint reserve1,) = pair.getReserves();
        (uint reserveInput, uint reserveOutput) = input == token0 ? (reserve0, reserve1) : (reserve1, reserve0);
        amountOutput = PancakeLibrary.getAmountOut(amountInput, reserveInput, reserveOutput);
        (uint amount0Out, uint amount1Out) = input == token0 ? (uint(0), amountOutput) : (amountOutput, uint(0));
        pair.swap(amount0Out, amount1Out, to, new bytes(0));
    }
}'''
# 3. the bound comes from the CALLER, the quote is never used as one
CALLER_BOUND = '''function swapIt(uint256 amountIn, uint256 minOut) external {
    uint256[] memory amounts = router.getAmountsOut(amountIn, path);
    emit Quoted(amounts[1]);
    router.swapExactTokensForTokens(amountIn, minOut, path, msg.sender, block.timestamp);
}'''
# 4. a balance DELTA, not a price: two tainted reads subtracted. Must not propagate.
DELTA = '''function harvest(address _token) public {
    uint _before = IERC20(_token).balanceOf(address(this));
    Strategy(s).withdraw(_token);
    uint _after = IERC20(_token).balanceOf(address(this));
    uint _amount = _after.sub(_before);
    uint _reward = _amount.mul(split).div(max);
    router.swapExactTokensForTokens(_amount, _reward, path, msg.sender, block.timestamp);
}'''
# 5. no swap call at all: a spot quote used for accounting is not this finding
NO_SINK = '''function value() external view returns (uint256) {
    uint256[] memory amounts = router.getAmountsOut(1e18, path);
    return amounts[1] * totalSupply / 1e18;
}'''
# 6. no quote at all
NO_QUOTE = '''function swapIt(uint256 amountIn, uint256 minOut) external {
    router.swapExactTokensForTokens(amountIn, minOut * 99 / 100, path, msg.sender, block.timestamp);
}'''
# 7. the quote is read AFTER the swap: it cannot be the bound of that swap
QUOTE_AFTER = '''function swapIt(uint256 amountIn, uint256 minOut) external {
    router.swapExactTokensForTokens(amountIn, minOut, path, msg.sender, block.timestamp);
    uint256[] memory amounts = router.getAmountsOut(amountIn, path);
    uint256 q = amounts[1];
    emit Done(q * 2);
}'''
# 8. the quote reaches argument 0 only - the amount IN, which is not a bound
ARG0_ONLY = '''function swapIt(uint256 x) external {
    uint256 q = router.getAmountsOut(x, path)[1];
    router.swapExactTokensForTokens(q * 2, 0, path, msg.sender, block.timestamp);
}'''
# 9. a bound-named PARAMETER compared in an if, not a require
IF_CHECKED = '''function swapExactTokensForETH(uint amountIn, uint amountOutMin) external {
    uint q = UniswapV2Library.getAmountOut(amountIn, r0, r1);
    if (q < amountOutMin) revert("slippage");
    PAIR.swap(0, q, msg.sender, new bytes(0));
}'''

CASES = [
    ('StratX2_PCS._safeSwap',            STRATX2,         ['TOD_V15_SPOT_BOUND']),
    ('MarketImpl.merketSell',            MARKETIMPL,      ['TOD_V15_SPOT_BOUND']),
    ('LuckyChip Dice._calculateRewards', DICE,            ['TOD_V15_SPOT_BOUND']),
    ('yearn Controller.yearn',           YEARN,           ['TOD_V15_SPOT_BOUND']),
    ('inline quote, scaled',             INLINE,          ['TOD_V15_SPOT_BOUND']),
    ('curve get_dy -> exchange',         CURVE,           ['TOD_V15_SPOT_BOUND']),
    ('caller bound checked (require)',   ROUTER_CHECKED,  []),
    ('router internal, pair.swap',       ROUTER_INTERNAL, []),
    ('bound from the caller',            CALLER_BOUND,    []),
    ('balance delta, not a price',       DELTA,           []),
    ('quote but no swap sink',           NO_SINK,         []),
    ('swap but no quote',                NO_QUOTE,        []),
    ('quote read after the swap',        QUOTE_AFTER,     []),
    ('quote reaches argument 0 only',    ARG0_ONLY,       []),
    ('caller bound checked (if/revert)', IF_CHECKED,      []),
]

# ---------------------------------------------------------------- the pieces, on their own
PIECE_CASES = [
    ('params of a multi-line header', lambda: T._params(STRATX2),
     ('_uniRouterAddress', '_amountIn', '_slippageFactor', '_path', '_to', '_deadline')),
    ('params when there is no header', lambda: T._params('{ uint x = 1; }'), ()),
    ('one projection step is taken', lambda: sorted(T.quoted_locals(STRATX2)), ['amountOut', 'amounts']),
    ('two tainted sources are not', lambda: sorted(T.quoted_locals(DELTA)), []),
    ('no quote, no locals', lambda: sorted(T.quoted_locals(NO_QUOTE)), []),
    ('require(q >= param) is a check', lambda: T.bound_checked(ROUTER_CHECKED, T._params(ROUTER_CHECKED),
                                                               T.quoted_locals(ROUTER_CHECKED)), True),
    ('no bound-named param, no check', lambda: T.bound_checked(STRATX2, T._params(STRATX2),
                                                               T.quoted_locals(STRATX2)), False),
    ('anchor line is the swap call', lambda: T.anchors(DICE)[0][1], 2),
]

if __name__ == '__main__':
    bad = 0
    for label, body, want in CASES:
        got = F(body)
        ok = got == want
        bad += not ok
        print('%-5s %-36s -> %s%s' % ('ok' if ok else 'FAIL', label, got or '[]',
                                      '' if ok else '   want %s' % (want or '[]')))
    print()
    for label, fn, want in PIECE_CASES:
        try:
            got = fn()
        except Exception as e:
            got = 'EXC %s' % e
        ok = got == want
        bad += not ok
        print('%-5s %-36s -> %s%s' % ('ok' if ok else 'FAIL', label, got,
                                      '' if ok else '   want %s' % (want,)))
    n = len(CASES) + len(PIECE_CASES)
    print('\n%d/%d pass' % (n - bad, n))
    sys.exit(1 if bad else 0)
