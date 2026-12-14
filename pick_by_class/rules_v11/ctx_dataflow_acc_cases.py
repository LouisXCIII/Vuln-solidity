import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ctx_ast import get_ast
from ctx_dataflow_acc import analyse_file
SRC = '''// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
interface IERC20 { function transfer(address,uint) external returns (bool); function transferFrom(address,address,uint) external returns (bool); }
interface IRouter { function swapExactTokensForTokens(uint,uint,address[] calldata,address,uint) external; }
interface IStaking { function migrateWithdraw(address,uint) external; }
contract V {
  address owner; IERC20 token; IRouter router; mapping(address=>uint) public stakes; mapping(address=>bool) public isPool;
  modifier onlyOwner() { require(msg.sender == owner); _; }
  modifier usedToken(address t) { require(isPool[t]); _; }
  function swapTokenU(uint256 amount, address _target) public { address[] memory path; router.swapExactTokensForTokens(amount, 0, path, _target, block.timestamp); }
  function payout(address to, uint a) external { token.transfer(to, a); }
  function withdraw(uint a) external { stakes[msg.sender] -= a; token.transfer(msg.sender, a); }
  function adminPay(address to, uint a) external onlyOwner { token.transfer(to, a); }
  function buy() external payable { token.transfer(msg.sender, msg.value * 10); }
  function migrateStake(address oldStaking, uint256 amount) external { IStaking(oldStaking).migrateWithdraw(msg.sender, amount); stakes[msg.sender] += amount; }
  function depositPool(address pool, uint amount) external usedToken(pool) { IStaking(pool).migrateWithdraw(msg.sender, amount); stakes[msg.sender] += amount; }
  function depositChecked(address pool, uint amount) external { require(isPool[pool], "no"); IStaking(pool).migrateWithdraw(msg.sender, amount); stakes[msg.sender] += amount; }
  function transferFee(uint256 amount, address tok, address from, address to) public { IERC20(tok).transferFrom(from, to, amount); }
  function pullOwn(uint amount) external { token.transferFrom(msg.sender, address(this), amount); stakes[msg.sender] += amount; }
  function pullApproved(address from, uint amount) external { require(stakes[from] >= amount); require(isPool[msg.sender]); token.transferFrom(from, address(this), amount); }
  function _transferFees(address tok, uint256 amount) public { IERC20(tok).transfer(owner, amount); }
  // G85 negatives (re-written shapes of cve_neg_sources FPs)
  function transfer(address to, uint v) public returns (bool) { return V0.transfer(to, v); }
  function buyWith(address user, address tok) public { uint n = IERC20(tok).allowance(user, address(this)); IERC20(tok).transferFrom(user, address(this), n); stakes[user] += n; }
  modifier versioned(address a) { require(isPool[a]); _; }
  function moveFor(address tok, address from, address to, uint v) public versioned(msg.sender) { IERC20(tok).transferFrom(from, to, v); }
}
contract Ex { struct Info { mapping(address=>uint) bal; uint total; } mapping(address=>Info) info; mapping(address=>mapping(address=>uint)) balanceOf;
  function _add(address t, address u, uint v) internal { balanceOf[t][u] += v; }
  function depositToken(address tok, uint v) external { IERC20(tok).transferFrom(msg.sender, address(this), v); _add(tok, msg.sender, v); }
  function depositInfo(IERC20 tok, uint v) external { Info storage i = info[address(tok)]; tok.transferFrom(msg.sender, address(this), v); i.bal[msg.sender] += v; }
}
contract V0 { mapping(address=>uint) bal; function transfer(address to, uint v) public returns (bool) { bal[msg.sender] -= v; bal[to] += v; return true; } }'''
want = {'swapTokenU': {'DF_UNAUTH_PAYOUT'}, 'payout': {'DF_UNAUTH_PAYOUT'}, 'withdraw': set(), 'adminPay': set(), 'buy': set(),
        'migrateStake': {'DF_UNTRUSTED_CREDIT'}, 'depositPool': set(), 'depositChecked': set(), 'transferFee': {'DF_THIRDPARTY_SPEND'},
        'pullOwn': set(), 'pullApproved': {'DF_THIRDPARTY_SPEND'}, '_transferFees': set(),
        'transfer': set(), 'buyWith': set(), 'moveFor': set(), 'depositToken': set(), 'depositInfo': set()}
ast, ver = get_ast(SRC, 'v.sol')
res = analyse_file(ast, SRC.encode())
lines = SRC.split('\n')
got = {}
for ln, d in res.items():
    import re
    m = re.search(r'function\s+(\w+)', lines[ln - 1]); got[m.group(1)] = d
bad = 0
for k, w in want.items():
    g = got.get(k, set())
    if g != w: bad += 1; print('FAIL', k, 'want', w, 'got', g)
print('%d/%d' % (len(want) - bad, len(want)))
