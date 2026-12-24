"""Hand-written contracts: which must alert and which must stay silent. SOLC_DIR=DIR python3 test_tod_typed.py (needs solc-v0.8.19, solc-v0.4.24)"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tod_typed as T

HEAD = '''pragma solidity ^0.8.0;
interface IERC20 { function transfer(address,uint256) external returns (bool); function transferFrom(address,address,uint256) external returns (bool);
  function balanceOf(address) external view returns (uint256); function approve(address,uint256) external returns (bool); }
interface IRouter { function swapExactTokensForTokens(uint a,uint m,address[] calldata p,address t,uint d) external returns (uint[] memory);
  function swapExactTokensForETHSupportingFeeOnTransferTokens(uint a,uint m,address[] calldata p,address t,uint d) external;
  function getAmountsOut(uint a,address[] calldata p) external view returns (uint[] memory);
  function addLiquidityETH(address t,uint a,uint m,uint n,address o,uint d) external payable returns (uint,uint,uint); }
interface IPair { function getReserves() external view returns (uint112,uint112,uint32); function swap(uint a,uint b,address t,bytes calldata d) external; }
interface IOracle { function price() external view returns (uint); }
interface ICurve { function exchange(int128 i,int128 j,uint256 dx,uint256 min_dy) external returns (uint256); }
interface IV3 { struct P { address tokenIn; address tokenOut; uint24 fee; address recipient; uint256 deadline; uint256 amountIn; uint256 amountOutMinimum; uint160 sqrtPriceLimitX96; }
  function exactInputSingle(P calldata p) external payable returns (uint256); }
contract C { IPair lp; IRouter router; ICurve curve; IV3 v3; IERC20 tok; IERC20 out; IOracle oracle; address owner; address pair; uint slip; bool swapOn = true;
  mapping(address => bool) keepers; mapping(address => uint) bal; bytes32 answer; mapping(uint => address) seller; mapping(uint => uint) price;
  constructor() { owner = msg.sender; }
  modifier onlyOwner() { require(msg.sender == owner, "no"); _; }
  function setSlip(uint s, bool b, address k, bytes32 a) external onlyOwner { slip = s; swapOn = b; keepers[k] = b; answer = a; }
  function path() internal view returns (address[] memory p) { p = new address[](2); p[0] = address(tok); p[1] = address(out); }
'''
P = 'router.swapExactTokensForTokens(a, %s, path(), address(this), block.timestamp);'
ZERO, QUOTE, FEE, ROLE, LIQ, HASH, SELL = T.PIDS
CASES = [                                                                  # (what, code, expected pids)
    ('zero minimum', 'function f(uint a) external { ' + P % 0 + ' }', {ZERO}),
    ('minimum 1', 'function f(uint a) external { ' + P % 1 + ' }', {ZERO}),
    ('zero through a helper', 'function f(uint a) external { g(a, 0); } function g(uint a, uint m) internal { ' + P % 'm' + ' }', {ZERO}),
    ('zero through a constant', 'uint constant M = 0; function f(uint a) external { ' + P % 'M' + ' }', {ZERO}),
    ('caller gives the minimum', 'function f(uint a, uint m) external { ' + P % 'm' + ' }', set()),
    ('caller minimum checked on the balance', 'function f(uint a, uint want) external { uint b = out.balanceOf(address(this)); ' + P % 0 + ' require(out.balanceOf(address(this)) - b >= want); }', set()),
    ('caller minimum checked on the return value', 'function f(uint a, uint want) external { uint[] memory r = ' + P % 0 + ' require(r[1] >= want); }', set()),
    ('only a check against zero', 'function f(uint a) external { uint[] memory r = ' + P % 0 + ' require(r[1] > 0); }', {ZERO}),
    ('minimum from storage', 'function f(uint a) external { ' + P % 'slip' + ' }', set()),
    ('minimum from an oracle', 'function f(uint a) external { ' + P % '(a * oracle.price() / 1e18)' + ' }', set()),
    ('quote of the same transaction', 'function f(uint a) external { uint[] memory q = router.getAmountsOut(a, path()); ' + P % '(q[1] * 95 / 100)' + ' }', {QUOTE}),
    ('quote with an owner slippage', 'function f(uint a) external { uint[] memory q = router.getAmountsOut(a, path()); ' + P % '(q[1] * slip / 100)' + ' }', {QUOTE}),
    ('quote compared with the caller limit', 'function f(uint a, uint want) external { uint[] memory q = router.getAmountsOut(a, path()); require(q[1] >= want); ' + P % 'q[1]' + ' }', set()),
    ('quote compared with an oracle', 'function f(uint a) external { uint q = router.getAmountsOut(a, path())[1]; require(q >= oracle.price()); ' + P % 'q' + ' }', set()),
    ('pair swap priced from the reserves', 'function f(uint a) external { (uint x, uint y,) = lp.getReserves(); uint o = a * y / (x + a); tok.transfer(address(lp), a); lp.swap(0, o, msg.sender, ""); }', {QUOTE}),
    ('pair swap with a caller limit', 'function f(uint a, uint w) external { (uint x, uint y,) = lp.getReserves(); uint o = a * y / (x + a); require(o >= w); tok.transfer(address(lp), a); lp.swap(0, o, msg.sender, ""); }', set()),
    ('owner only', 'function f(uint a) external onlyOwner { ' + P % 0 + ' }', {ROLE}),
    ('keeper only', 'function f(uint a) external { require(keepers[msg.sender]); ' + P % 0 + ' }', {ROLE}),
    ('if (!keeper) revert', 'function f(uint a) external { if (!keepers[msg.sender]) revert(); ' + P % 0 + ' }', {ROLE}),
    ('caller must be an EOA', 'function f(uint a) external { require(msg.sender == tx.origin); ' + P % 0 + ' }', {ZERO}),
    ('fee swap', 'function transfer(address to, uint a) external returns (bool) { if (swapOn && msg.sender != pair) sw(bal[address(this)]); bal[msg.sender] -= a; bal[to] += a; return true; }'
     ' function sw(uint a) private { router.swapExactTokensForETHSupportingFeeOnTransferTokens(a, 0, path(), address(this), block.timestamp); }', {FEE}),
    ('Curve', 'function f(uint a) external { curve.exchange(0, 1, a, 0); }', {ZERO}),
    ('Uniswap v3', 'function f(uint a) external { v3.exactInputSingle(IV3.P(address(tok), address(out), 500, address(this), block.timestamp, a, 0, 0)); }', {ZERO}),
    ('Uniswap v3, named fields', 'function f(uint a) external { IV3.P memory p = IV3.P({tokenIn: address(tok), tokenOut: address(out), fee: 500, recipient: address(this), deadline: block.timestamp, amountIn: a, amountOutMinimum: 0, sqrtPriceLimitX96: 0}); v3.exactInputSingle(p); }', {ZERO}),
    ('Uniswap v3 with a price limit', 'function f(uint a, uint160 l) external { v3.exactInputSingle(IV3.P(address(tok), address(out), 500, address(this), block.timestamp, a, 0, l)); }', set()),
    ('Uniswap v3, minimum set later', 'function f(uint a, uint want) external { IV3.P memory p; p.amountIn = a; p.amountOutMinimum = want; v3.exactInputSingle(p); }', set()),
    ('profit must be positive', 'function f(uint a) external { uint b = tok.balanceOf(address(this)); ' + P % 0 + ' require(tok.balanceOf(address(this)) > b); }', set()),
    ('a loan has to be repaid', 'function f(uint a, uint loan) external { ' + P % 0 + ' out.transfer(pair, loan); }', set()),
    ('a later leg has the minimum', 'function f(uint a, uint m) external { h(a, m); } function h(uint a, uint z) internal { ' + P % 0 + ' ' + P % 'z' + ' }', set()),
    ('self-owned or funding wallet', 'address w; function f(uint a) external { require(w == msg.sender || owner == msg.sender || owner == address(this)); ' + P % 0 + ' }', {ROLE}),
    ('deployer stored at creation', 'address dep = msg.sender; function f(uint a) external { require(msg.sender == dep); ' + P % 0 + ' }', {ROLE}),
    ('registered callers', 'mapping(address => address) vaults; function reg(address a) external onlyOwner { vaults[a] = a; } function f(uint a) external { require(vaults[msg.sender] != address(0)); ' + P % 0 + ' }', {ROLE}),
    ('holders are not a role', 'function f(uint a) external { require(bal[msg.sender] != 0); ' + P % 0 + ' }', {ZERO}),
    ('flag set for known callers', 'address[] ex; function f(uint a) external { bool ok = false; for (uint i; i < ex.length; i++) { if (msg.sender == ex[i]) { ok = true; } } require(ok); ' + P % 0 + ' }', {ROLE}),
    ('list lookup by a helper', 'address[] ex; function known(address a) internal view returns (bool, uint) { for (uint i; i < ex.length; i++) { if (ex[i] == a) { return (true, i); } } return (false, 0); }'
     ' function f(uint a) external { (bool ok, ) = known(msg.sender); require(ok); ' + P % 0 + ' }', {ROLE}),
    ('burn runs the fee swap', 'function burn(uint a) external { _transfer(msg.sender, address(0), a); } function _transfer(address f, address to, uint a) internal { if (swapOn) sw(bal[address(this)]); bal[f] -= a; bal[to] += a; }'
     ' function sw(uint a) private { router.swapExactTokensForETHSupportingFeeOnTransferTokens(a, 0, path(), address(this), block.timestamp); }', {FEE}),
    ('flash loan callback', 'function onFlashLoan(uint a) external { ' + P % 0 + ' }', set()),
    ('caller chooses the router', 'function f(IRouter router, uint a, address[] calldata q) external { router.swapExactTokensForTokens(a, 0, q, msg.sender, block.timestamp); }', set()),
    ('liquidity', 'function f(uint a) external payable { router.addLiquidityETH{value: msg.value}(address(tok), a, 0, 0, owner, block.timestamp); }', {LIQ}),
    ('liquidity, owner', 'function f(uint a) external payable onlyOwner { router.addLiquidityETH{value: msg.value}(address(tok), a, 0, 0, owner, block.timestamp); }', set()),
    ('liquidity with one minimum', 'function f(uint a, uint m) external payable { router.addLiquidityETH{value: msg.value}(address(tok), a, m, 0, owner, block.timestamp); }', set()),
    ('hash prize', 'function f(string calldata s) external { require(keccak256(bytes(s)) == answer); payable(msg.sender).transfer(1 ether); }', {HASH}),
    ('hash prize in an if', 'function f(string calldata s) external { if (keccak256(abi.encode(s)) == answer) { payable(msg.sender).transfer(address(this).balance); } }', {HASH}),
    ('answer bound to the sender', 'function f(string calldata s) external { require(keccak256(abi.encode(s, msg.sender)) == answer); payable(msg.sender).transfer(1 ether); }', set()),
    ('fixed receiver', 'function f(string calldata s) external { require(keccak256(bytes(s)) == answer); payable(owner).transfer(1 ether); }', set()),
    ('only one person may answer', 'function f(string calldata s) external { require(msg.sender == owner && keccak256(bytes(s)) == answer); payable(msg.sender).transfer(1 ether); }', set()),
    ('seller can raise the price', 'function set(uint i, uint p) external { require(seller[i] == msg.sender); price[i] = p; } function buy(uint i) external { tok.transferFrom(msg.sender, seller[i], price[i]); seller[i] = msg.sender; }', {SELL}),
    ('listing copied to memory', 'struct L { address s; uint price; } mapping(uint => L) ls; function set(uint i, uint p) external { require(ls[i].s == msg.sender); ls[i].price = p; } function buy(uint i) external { L memory l = ls[i]; tok.transferFrom(msg.sender, l.s, l.price); out.transferFrom(l.s, msg.sender, i); }', {SELL}),
    ('debt, nothing is sold', 'struct L { address s; uint cost; } mapping(uint => L) ls; function set(uint i, uint p) external { require(ls[i].s == msg.sender); ls[i].cost = p; } function pay(uint i) external { tok.transferFrom(msg.sender, owner, ls[i].cost); }', set()),
    ('buyer gives a limit', 'function set(uint i, uint p) external { require(seller[i] == msg.sender); price[i] = p; } function buy(uint i, uint maxP) external { require(price[i] <= maxP); tok.transferFrom(msg.sender, seller[i], price[i]); seller[i] = msg.sender; }', set()),
    ('only the owner sets prices', 'function set(uint i, uint p) external onlyOwner { price[i] = p; } function buy(uint i) external { tok.transferFrom(msg.sender, seller[i], price[i]); }', set()),
]
OLD = '''pragma solidity ^0.4.24;
contract Q { bytes32 h; function Try(string r) external payable { require(msg.sender == tx.origin); if (h == keccak256(r) && msg.value > 1 ether) { msg.sender.transfer(this.balance); } }
  function Start(string r) public payable { if (h == 0x0) { h = keccak256(r); } } }'''


def main():
    bad = 0
    for what, code, want in CASES + [('0.4 quiz', None, {HASH})]:
        got, status = T.analyze({'a.sol': OLD if code is None else HEAD + code + '\n}'})
        if got is None or {x['pid'] for x in got} != want:
            bad += 1
            print('FAIL', what, status, got and [(x['pid'], x['entry']) for x in got], 'expected', want)
    print('%d cases, %d failed' % (len(CASES) + 1, bad))
    return bad


if __name__ == '__main__':
    sys.exit(bool(main()))
