"""G87 cases: DF_UNGUARDED_SETTER (HPAY 2022: setToken writes a struct member of a state variable a base declares in
ANOTHER file) and DF_ACT_FOR_PARAM (Bazaar 2024: exitPool acts for a caller-chosen `sender`, pays a caller-chosen
recipient). Shapes re-written, not copied."""
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ctx_interproc_acc import Project

BASE = '''pragma solidity ^0.8.0;
interface IERC20 { function transfer(address, uint) external returns (bool); }
contract StakingBase { struct Config { IERC20 stakingToken; IERC20 rewardsToken; uint rate; } Config public configuration; address owner;
  modifier onlyOwner() { require(msg.sender == owner); _; } }'''
CHILD = '''pragma solidity ^0.8.0;
import "./base.sol";
contract Relock is StakingBase {
  function setToken(address a) public { configuration.stakingToken = IERC20(a); configuration.rewardsToken = IERC20(a); }
  function setRate(uint r) public onlyOwner { configuration.rate = r; }
  function claim() external { configuration.rewardsToken.transfer(msg.sender, 1); }
}'''
VAULT = '''pragma solidity ^0.8.0;
interface IPool { function onExit(bytes32 id, address sender, address recipient) external returns (uint); }
interface IERC20 { function transfer(address, uint) external returns (bool); }
contract Vault { mapping(address=>mapping(address=>bool)) approvedRelayer; IERC20 token; mapping(address=>uint) rewards;
  function _send(address to, uint v) internal { token.transfer(to, v); }
  function exitPool(bytes32 id, IPool pool, address sender, address recipient) external { uint a = pool.onExit(id, sender, recipient); _send(recipient, a); }
  function exitChecked(bytes32 id, IPool pool, address sender, address recipient) external { require(msg.sender == sender); uint a = pool.onExit(id, sender, recipient); _send(recipient, a); }
  function exitRelayed(bytes32 id, IPool pool, address sender, address recipient) external { require(approvedRelayer[sender][msg.sender]); uint a = pool.onExit(id, sender, recipient); _send(recipient, a); }
  function claimFor(IPool pool, address user) external { uint a = pool.onExit(0, user, user); _send(user, a); }
  function setUp(address t) external initializer { token = IERC20(t); }
  modifier initializer() { _; }
}'''
NEG = '''pragma solidity ^0.8.0;
import "./solmate/Auth.sol";
contract N is Auth { struct T { uint area; address w; } mapping(address=>T) tr; address owner; address router; uint total;
  function h() external { require(msg.sender == owner || tr[msg.sender].w == msg.sender); }
  function moveToArea(uint a, address w) external { tr[msg.sender].area = a; tr[msg.sender].w = w; }
  function setRouter(address r) external requiresAuth { router = r; }
  function addLocked(uint a) external { total += a; }
  function _initialize(address o) internal { require(owner == address(0)); owner = o; }
  function initialize(address o) external { _initialize(o); }
}'''
want = {('child.sol', 'setToken', 'DF_UNGUARDED_SETTER'), ('vault.sol', 'exitPool', 'DF_ACT_FOR_PARAM')}
got = set()
for files in ([('base.sol', BASE), ('child.sol', CHILD)], [('vault.sol', VAULT)], [('neg.sol', NEG)]):
    P = Project(files)
    src = dict(files)
    assert all(P.file_ok.values()), 'a case source does not parse'
    for (p, ln), d in P.analyse().items():
        fn = re.search(r'function\s+(\w+)', src[p].split('\n')[ln - 1]).group(1)
        for x in d:
            got.add((p, fn, x))
for b in sorted((want - got) | (got - want)):
    print('FAIL', b, 'missing' if b in want else 'unwanted')
print('%d/%d positives, %d unwanted  (negatives: setRate onlyOwner, exitChecked, exitRelayed, claimFor, setUp initializer, neg.sol: indexed struct, requiresAuth w/o body, uint setter, init -> _initialize)'
      % (len(want & got), len(want), len(got - want)))
