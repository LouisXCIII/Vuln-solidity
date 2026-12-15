"""G90 cases for DF_STALE_EXPOSED (Compound-fork cross-market reentrancy, shape re-written)."""
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ctx_interproc_acc import Project
S = '''pragma solidity ^0.5.16;
interface IERC20 { function transfer(address, uint) external returns (bool); }
contract CToken { struct Snap { uint principal; uint idx; } IERC20 underlying; mapping(address=>Snap) accountBorrows; uint internal totalBorrows; bool _notEntered = true; uint hidden;
  modifier nonReentrant() { require(_notEntered); _notEntered = false; _; _notEntered = true; }
  function borrowBalanceStored(address a) public view returns (uint) { return accountBorrows[a].principal; }
  function doTransferOut(address to, uint a) internal { underlying.transfer(to, a); }
  function borrowFresh(address borrower, uint a) internal { uint prior = accountBorrows[borrower].principal; doTransferOut(borrower, a); accountBorrows[borrower].principal = prior + a; totalBorrows += a; }
  function borrowInternal(uint a) internal nonReentrant { borrowFresh(msg.sender, a); }
  function borrow(uint a) external { borrowInternal(a); }
  function borrowFixed(uint a) external nonReentrant { uint prior = accountBorrows[msg.sender].principal; accountBorrows[msg.sender].principal = prior + a; doTransferOut(msg.sender, a); }
  function claimHidden(uint a) external nonReentrant { uint h = hidden; doTransferOut(msg.sender, a); hidden = h + a; }
}'''
want = {'borrow'}
P = Project([('c.sol', S)]); assert P.contracts
L = S.split('\n'); got = set(); other = set()
for (p, ln), d in P.analyse().items():
    fn = re.search(r'function\s+(\w+)', L[ln - 1]).group(1)
    if 'DF_STALE_EXPOSED' in d: got.add(fn)
    if d & {'DF_REENTRANT_HOOK', 'DF_REENTRANT_TOKEN'}: other.add(fn)
for b in sorted((want - got) | (got - want)):
    print('FAIL', b, 'missing' if b in want else 'unwanted')
print('%d/%d positives, %d unwanted; unlocked-tier firings (want none): %s  (negatives: borrowFixed CEI, claimHidden state no outsider reads)'
      % (len(want & got), len(want), len(got - want), sorted(other) or '-'))
