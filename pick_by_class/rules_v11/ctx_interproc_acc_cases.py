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
# G85 negatives, one per cause read in cve_neg_sources (shapes re-written, not copied)
NEG = '''pragma solidity ^0.4.24;
contract Base { mapping(address=>uint) bal; address owner;
  function isOwner() internal view returns (bool) { return msg.sender == owner; }
  function transfer(address to, uint v) public returns (bool) { bal[msg.sender] -= v; bal[to] += v; return true; } }
contract Own is Base {
  function replaceOwner(address n) external returns (bool) { require(isOwner()); owner = n; return true; }
  function transfer(address to, uint v) public returns (bool) { return Base.transfer(to, v); } }
contract Reg { mapping(address=>bool) ok; modifier isVersioned(address a) { require(ok[a]); _; }
  address admin; function setAdmin(address a) isVersioned(msg.sender) public { admin = a; }
  function f() public { require(msg.sender == admin); } }
contract Once { address asset; address owner; modifier immutable(address a) { if (a != 0x0) return; _; }
  function init(address a) immutable(asset) public { asset = a; }
  function setUp(address o) public payable { require(asset == 0x0); require(msg.value >= 1 ether); owner = o; asset = msg.sender; }
  function g() public { require(msg.sender == asset || msg.sender == owner); } }
contract Back { bool dele; address proxy; address lib;
  function delegateReserves() public { require(!dele); proxy = msg.sender; dele = !dele; }
  function setLib(address a) public { require(msg.sender == proxy); lib = a; } }
contract Init { address owner; bool private _i; modifier initializer() { require(!_i); _; _i = true; }
  function __X_init(address o) public initializer { owner = o; }
  function h() public { require(msg.sender == owner); } }
interface IBal { function balanceOf(address) external view returns (uint); }
contract Wrap { uint totalSupply; uint held; address under; mapping(address=>uint) bal;
  function deposit(address dst) public { uint b = IBal(under).balanceOf(address(this)); uint w = b - held; bal[dst] += w; totalSupply += w; held = b; } }
contract Sim { address owner; function simulate(address a) public { owner = a; revert("simulation"); }
  function h() public { require(msg.sender == owner); } }
interface IACL { function has(bytes32, address) external view returns (bool); }
contract Lid { IACL acl; address oracle; modifier auth(bytes32 r) { require(acl.has(r, msg.sender)); _; }
  function setOracle(address o) external auth("ORACLE") { oracle = o; }
  function h() public { require(msg.sender == oracle); } }
contract Exch { bytes32 hash; mapping(bytes32=>bool) orders;
  function order(uint a) public { hash = keccak256(a); orders[hash] = true; }
  function trade(uint8 v, bytes32 r, bytes32 s) public { require(ecrecover(hash, v, r, s) == msg.sender); } }
'''
# G85 (Akt.io): a base's public mint reaches `_mint`, which the deployed child overrides behind onlyOwner
NEG8 = '''pragma solidity ^0.8.0;
contract Tok { uint _totalSupply; mapping(address=>uint) _bal; address _owner;
  modifier onlyOwner() { require(msg.sender == _owner); _; }
  function _mint(address a, uint n) internal virtual { _totalSupply += n; _bal[a] += n; } }
contract Mintable is Tok { bool done; modifier canMint() { require(!done); _; }
  function mint(address a, uint n) public canMint { _mint(a, n); } }
contract Pausable20 is Mintable { function _mint(address a, uint n) internal override onlyOwner { super._mint(a, n); } }
'''
_n8 = sorted(Project([('neg8.sol', NEG8)]).analyse().items())
PN = Project([('neg.sol', NEG)])
_nl = NEG.split('\n')
_pos_line = next(i + 1 for i, l in enumerate(_nl) if 'function delegateReserves' in l)
_neg_res = PN.analyse()
neg_bad = sorted(kv for kv in _neg_res.items() if kv[0][1] != _pos_line) + _n8
assert len(PN.contracts) > 8 and len(Project([('neg8.sol', NEG8)]).contracts) == 3, 'a negative source no longer parses'
if _neg_res.get(('neg.sol', _pos_line)) != {'DF_GUARDVAR_WRITE'}:      # G85: a FREE one-shot that hands the role to the caller (NGFS)
    neg_bad.append((('neg.sol', _pos_line), 'want DF_GUARDVAR_WRITE, got %s' % _neg_res.get(('neg.sol', _pos_line))))
for k, d in neg_bad:
    print('FAIL negative', k, d)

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
bad += len(neg_bad)
print('%d/%d   (negatives clean: %s; Ownable.transferOwnership, SafeOwn.setFee, GoodToken.mint/buy, MoonSafe, EFLeverSafe, NGFS.reserveMultiSync, G85 neg.sol)' % (len(want) - bad, len(want), not neg_bad))
print('%d/%d   (negatives: Ownable.transferOwnership, SafeOwn.setFee, GoodToken.mint/buy, MoonSafe, EFLeverSafe, NGFS.reserveMultiSync)' % (len(want) - bad, len(want)))
