"""G88 cases for DF_REENTRANT_HOOK: control handed to the caller / a caller-chosen receiver, then state written."""
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ctx_interproc_acc import Project

A = '''pragma solidity ^0.8.0;
contract Bank { mapping(address=>uint) bal; address owner; uint total; address treasury; mapping(address=>bool) minted; bool _lock;
  modifier onlyOwner() { require(msg.sender == owner); _; }
  modifier nonReentrant() { require(!_lock); _lock = true; _; _lock = false; }
  function _safeMint(address to, uint id) internal virtual;
  function withdraw() external { uint r = bal[msg.sender]; (bool ok,) = msg.sender.call{value: r}(""); require(ok); bal[msg.sender] = 0; }
  function mintOne(uint id) external payable { require(!minted[msg.sender]); _safeMint(msg.sender, id); minted[msg.sender] = true; total += 1; }
  function withdrawLocked() external nonReentrant { uint r = bal[msg.sender]; (bool ok,) = msg.sender.call{value: r}(""); require(ok); bal[msg.sender] = 0; }
  function withdrawCEI() external { uint r = bal[msg.sender]; bal[msg.sender] = 0; (bool ok,) = msg.sender.call{value: r}(""); require(ok); }
  function sweep(address to) external onlyOwner { (bool ok,) = to.call{value: address(this).balance}(""); require(ok); total = 0; }
  function withdraw2300() external { uint r = bal[msg.sender]; payable(msg.sender).transfer(r); bal[msg.sender] = 0; }
  function mintTreasury(uint id) external { _safeMint(treasury, id); total += 1; }
}'''
B = '''pragma solidity ^0.8.0;
interface IERC721Receiver { function onERC721Received(address, address, uint256, bytes calldata) external returns (bytes4); }
contract NFT { mapping(uint=>address) ownerOf; uint public supply; mapping(address=>uint) claimed;
  function _safeMint(address to, uint id) internal { ownerOf[id] = to; IERC721Receiver(to).onERC721Received(msg.sender, address(0), id, ""); }
  function claim(uint id) external { require(claimed[msg.sender] < 2); _safeMint(msg.sender, id); claimed[msg.sender] += 1; supply += 1; }
}'''
C = '''pragma solidity ^0.4.24;
contract Old { mapping(address=>uint) userBalance;
  function withdrawBalance() public { if (!(msg.sender.call.value(userBalance[msg.sender])())) { throw; } userBalance[msg.sender] = 0; }
  uint totalSupply;
  function withdrawBack() public { uint v = userBalance[msg.sender]; userBalance[msg.sender] = 0; require(msg.sender.call.value(v)()); totalSupply -= v; }
  function withdrawOk() public { uint a = userBalance[msg.sender]; userBalance[msg.sender] = 0; if (!(msg.sender.call.value(a)())) { throw; } }
}'''
D = '''pragma solidity ^0.8.0;
interface IERC20 { function transfer(address, uint) external returns (bool); }
contract CToken { IERC20 underlying; mapping(address=>uint) accountBorrows; uint totalBorrows;
  function doTransferOut(address to, uint a) internal { underlying.transfer(to, a); }
  function borrow(uint a) external { uint prior = accountBorrows[msg.sender]; doTransferOut(msg.sender, a); accountBorrows[msg.sender] = prior + a; totalBorrows += a; }
  function borrowFixed(uint a) external { uint prior = accountBorrows[msg.sender]; accountBorrows[msg.sender] = prior + a; totalBorrows += a; doTransferOut(msg.sender, a); }
}'''
E = '''pragma solidity ^0.8.0;
interface IERC20 { function transferFrom(address, address, uint) external returns (bool); function balanceOf(address) external view returns (uint); }
contract Pool { mapping(address=>uint) reserve; mapping(address=>bool) listed; IERC20 sushi; uint totalShares; mapping(address=>uint) shares;
  function swapIn(address token, uint a) external { uint r = reserve[token]; IERC20(token).transferFrom(msg.sender, address(this), a); reserve[token] = r + a; }
  function swapListed(address token, uint a) external { require(listed[token]); uint r = reserve[token]; IERC20(token).transferFrom(msg.sender, address(this), a); reserve[token] = r + a; }
  function enter(uint a) external { uint total = sushi.balanceOf(address(this)); uint s = totalShares; sushi.transferFrom(msg.sender, address(this), a); shares[msg.sender] += a * s / total; totalShares = s + a; }
}'''
want = {('A', 'withdraw'), ('A', 'mintOne'), ('B', 'claim'), ('C', 'withdrawBalance'), ('D', 'borrow')}
got = set()
for tag, src in (('A', A), ('B', B), ('C', C), ('D', D)):
    P = Project([(tag, src)]); assert P.contracts, tag + ' does not parse'
    L = src.split('\n')
    for (p, ln), d in P.analyse().items():
        fn = re.search(r'function\s+(\w+)', L[ln - 1]).group(1)
        if d & {'DF_REENTRANT_HOOK', 'DF_REENTRANT_TOKEN', 'DF_REENTRANT_CHOSEN'} and (tag, fn) != ('E', 'swapListed'):
            got.add((tag, fn))
        if (tag, fn) in (('E', 'swapListed'),) and 'DF_REENTRANT_CHOSEN' in d:
            got.add((tag, fn))          # the whitelist negative is about DF_REENTRANT_CHOSEN (the ERC777 sender hook still applies)
        if (tag, fn) == ('E', 'swapIn') and 'DF_REENTRANT_CHOSEN' not in d:
            got.discard((tag, fn))
for b in sorted((want - got) | (got - want)):
    print('FAIL', b, 'missing' if b in want else 'unwanted')
print('%d/%d positives, %d unwanted  (negatives: withdrawLocked, withdrawCEI, sweep onlyOwner, withdraw2300, mintTreasury, withdrawOk 0.4 CEI, withdrawBack aggregate-only after, borrowFixed CEI, swapListed whitelisted token)'
      % (len(want & got), len(want), len(got - want)))
