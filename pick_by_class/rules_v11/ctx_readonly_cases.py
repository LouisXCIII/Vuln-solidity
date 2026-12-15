"""G93 cases for DF_READONLY_PRICE (shapes re-written)."""
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ctx_interproc_acc import Project
S = '''pragma solidity ^0.8.0;
interface ICurve { function get_virtual_price() external view returns (uint); function withdraw_admin_fees() external; }
interface IBal { function getRate() external view returns (uint); }
contract Oracle { ICurve pool; function getPrice() external view returns (uint) { return pool.get_virtual_price() * 2; } }
contract SafeOracle { ICurve pool;
  function getPrice() external returns (uint) { pool.withdraw_admin_fees(); return pool.get_virtual_price(); } }
contract BalOracle { IBal pool; function price() public view returns (uint) { return pool.getRate(); } }
contract Sale { IX x; function buy() external payable { uint r = x.getRate("ETH"); } }
interface IX { function getRate(string calldata) external view returns (uint); }
contract Own { uint r = 1; function getRate() public view returns (uint) { return r; } function value() external view returns (uint) { return this.getRate(); } }
'''
want = {('Oracle', 'getPrice'), ('BalOracle', 'price')}
P = Project([('o.sol', S)]); assert P.contracts
L = S.split('\n'); got = set()
for (p, ln), d in P.analyse().items():
    if 'DF_READONLY_PRICE' in d:
        cn = re.findall(r'contract\s+(\w+)', '\n'.join(L[:ln]))[-1]
        got.add((cn, re.search(r'function\s+(\w+)', L[ln - 1]).group(1)))
for b in sorted((want - got) | (got - want)):
    print('FAIL', b, 'missing' if b in want else 'unwanted')
print('%d/%d positives, %d unwanted  (negatives: SafeOracle trips the pool lock, Own reads itself, Sale custom getRate(string))' % (len(want & got), len(want), len(got - want)))
