import os, sys, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ctx_interproc_acc import Project
LIB = '''// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
abstract contract Context { function _msgSender() internal view virtual returns (address) { return msg.sender; } }
abstract contract Ownable is Context {
  address private _owner;
  modifier onlyOwner() { require(owner() == _msgSender(), "Ownable: caller is not the owner"); _; }
  function owner() public view virtual returns (address) { return _owner; }
  function _transferOwnership(address newOwner) internal virtual { _owner = newOwner; }
  function transferOwnership(address newOwner) public virtual onlyOwner { _transferOwnership(newOwner); }
}
contract ERC20 is Context {
  mapping(address=>uint) internal _balances; uint256 internal _totalSupply;
  function _mint(address account, uint256 amount) internal virtual { _totalSupply += amount; _balances[account] += amount; }
}'''
MAIN = '''// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
import "./lib.sol";
interface IVault { function flashLoan(address, address[] memory, uint256[] memory, bytes memory) external; }
contract ROI is Ownable { function transferOwnership(address newOwner) public override { require(newOwner != address(0)); _transferOwnership(newOwner); } }
contract SafeOwn is Ownable { function setFee(uint f) external onlyOwner { fee = f; } uint fee; }
contract Shezmu is ERC20 { function mint(address _account, uint256 _amount) public returns (bool) { _mint(_account, _amount); return true; } }
contract GoodToken is ERC20, Ownable { function mint(address a, uint256 n) external onlyOwner { _mint(a, n); } function buy() external payable { _mint(msg.sender, msg.value); } }
contract Moon {
  address pool; mapping(address=>uint) shares;
  function executeOperation(address token, uint256 amt, uint256 premium, address initiator, bytes calldata params) external returns (bool) {
    require(msg.sender == pool); shares[address(this)] += amt; IERC20(token).transfer(pool, amt + premium); return true; }
}
contract MoonSafe {
  address pool; mapping(address=>uint) shares;
  function executeOperation(address token, uint256 amt, uint256 premium, address initiator, bytes calldata params) external returns (bool) {
    require(msg.sender == pool); require(initiator == address(this)); shares[address(this)] += amt; return true; }
}
contract EFLever {
  address vault; bool flashing; uint public total;
  function receiveFlashLoan(address[] memory tokens, uint256[] memory amounts, uint256[] memory fees, bytes memory data) external {
    require(msg.sender == vault); total = total + amounts[0]; }
}
contract EFLeverSafe {
  address vault; bool flashing; uint public total;
  function receiveFlashLoan(address[] memory tokens, uint256[] memory amounts, uint256[] memory fees, bytes memory data) external {
    require(msg.sender == vault && flashing); total = total + amounts[0]; }
}
contract NGFS {
  address _lib;
  function setProxySync(address _addr) external { require(_addr != address(0)); _lib = _addr; }
  function reserveMultiSync(address a, uint v) public { require(msg.sender == _lib); bal[a] = v; }
  mapping(address=>uint) bal;
}
interface IERC20 { function transfer(address,uint) external returns (bool); }'''
P = Project([('lib.sol', LIB), ('main.sol', MAIN)])
res = P.analyse()
got = {}
for (path, ln), d in res.items():
    src = (LIB if path == 'lib.sol' else MAIN).split('\n')
    m = re.search(r'contract\s+(\w+)', '\n'.join(src[:ln]).split('contract')[-1].join(['contract', '']) if False else '')
    fn = re.search(r'function\s+(\w+)', src[ln - 1])
    cn = [x for x in re.findall(r'contract\s+(\w+)', '\n'.join(src[:ln]))][-1]
    got[(cn, fn.group(1))] = d
want = {('ROI', 'transferOwnership'): {'DF_GUARDVAR_WRITE'}, ('Shezmu', 'mint'): {'DF_UNAUTH_MINT'},
        ('Moon', 'executeOperation'): {'DF_UNVALIDATED_CALLBACK'}, ('EFLever', 'receiveFlashLoan'): {'DF_UNVALIDATED_CALLBACK'},
        ('NGFS', 'setProxySync'): {'DF_GUARDVAR_WRITE'}}
bad = 0
for k in set(want) | set(got):
    if got.get(k, set()) != want.get(k, set()):
        bad += 1; print('FAIL', k, 'want', want.get(k), 'got', got.get(k))
print('%d/%d   (negatives: Ownable.transferOwnership, SafeOwn.setFee, GoodToken.mint/buy, MoonSafe, EFLeverSafe, NGFS.reserveMultiSync)' % (len(want) - bad, len(want)))
