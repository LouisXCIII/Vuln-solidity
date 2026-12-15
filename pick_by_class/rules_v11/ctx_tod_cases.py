"""G89 cases for DF_SANDWICHABLE_SWAP."""
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ctx_interproc_acc import Project
S = '''pragma solidity ^0.8.0;
interface IR { function swapExactTokensForTokens(uint, uint, address[] calldata, address, uint) external returns (uint[] memory);
  function getAmountsOut(uint, address[] calldata) external view returns (uint[] memory);
  function addLiquidityETH(address, uint, uint, uint, address, uint) external payable returns (uint, uint, uint); }
interface IV3 { struct P { address tokenIn; address tokenOut; uint24 fee; address recipient; uint256 amountIn; uint256 amountOutMinimum; uint160 sqrtPriceLimitX96; }
  function exactInputSingle(P calldata) external returns (uint); }
contract C { IR r; IV3 v3; address owner; address[] path; address token;
  modifier onlyOwner() { require(msg.sender == owner); _; }
  function harvest() external { r.swapExactTokensForTokens(1e18, 0, path, address(this), block.timestamp); }
  function compound() external { uint q = r.getAmountsOut(1e18, path)[1]; r.swapExactTokensForTokens(1e18, q * 99 / 100, path, address(this), block.timestamp); }
  function _swapAll() internal { r.swapExactTokensForTokens(1e18, 0, path, address(this), block.timestamp); }
  function rebalance() external { _swapAll(); }
  function addLiq() external payable { r.addLiquidityETH{value: msg.value}(token, 1e18, 0, 0, address(this), block.timestamp); }
  function v3swap() external { v3.exactInputSingle(IV3.P({tokenIn: token, tokenOut: token, fee: 3000, recipient: address(this), amountIn: 1, amountOutMinimum: 0, sqrtPriceLimitX96: 0})); }
  function swapUser(uint minOut) external { r.swapExactTokensForTokens(1e18, minOut, path, msg.sender, block.timestamp); }
  function harvestOwner() external onlyOwner { r.swapExactTokensForTokens(1e18, 0, path, address(this), block.timestamp); }
}'''
want = {'harvest', 'compound', 'rebalance', 'addLiq', 'v3swap'}
P = Project([('c.sol', S)]); assert P.contracts
L = S.split('\n'); got = set()
for (p, ln), d in P.analyse().items():
    if 'DF_SANDWICHABLE_SWAP' in d:
        got.add(re.search(r'function\s+(\w+)', L[ln - 1]).group(1))
for b in sorted((want - got) | (got - want)):
    print('FAIL', b, 'missing' if b in want else 'unwanted')
print('%d/%d positives, %d unwanted  (negatives: swapUser caller minOut, harvestOwner onlyOwner)' % (len(want & got), len(want), len(got - want)))
