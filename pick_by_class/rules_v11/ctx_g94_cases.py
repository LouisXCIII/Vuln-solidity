"""G94 cases: DF_REENTRANT_STORED (SpankChain shape) and DF_ERC777_SENDER (LendfMe shape), re-written."""
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ctx_interproc_acc import Project
S = '''pragma solidity ^0.8.0;
interface IT { function transfer(address, uint) external returns (bool); function transferFrom(address, address, uint) external returns (bool); }
contract LC { struct Ch { IT token; address a; uint bal; bool open; } mapping(bytes32=>Ch) Channels; IT fixedToken; address owner;
  mapping(address=>uint) supplyBal; mapping(address=>bool) listed;
  function createChannel(bytes32 id, IT _token, uint b) external { Channels[id].token = _token; Channels[id].a = msg.sender; Channels[id].bal = b; Channels[id].open = true; }
  function timeout(bytes32 id) external { require(Channels[id].open); Channels[id].token.transfer(Channels[id].a, Channels[id].bal); Channels[id].open = false; Channels[id].bal = 0; }
  function timeoutCEI(bytes32 id) external { require(Channels[id].open); uint b = Channels[id].bal; Channels[id].open = false; Channels[id].bal = 0; Channels[id].token.transfer(Channels[id].a, b); }
  function payFixed(uint a) external { uint s = supplyBal[msg.sender]; fixedToken.transfer(msg.sender, a); supplyBal[msg.sender] = s - a; }
  function supply(IT asset, uint a) external { require(listed[address(asset)]); uint s = supplyBal[msg.sender]; asset.transferFrom(msg.sender, address(this), a); supplyBal[msg.sender] = s + a; }
  struct Bal { uint principal; } mapping(address=>mapping(address=>Bal)) bals;
  function supplyPtr(IT asset, uint a) external { require(listed[address(asset)]); Bal storage b = bals[msg.sender][address(asset)]; uint p = b.principal; asset.transferFrom(msg.sender, address(this), a); b.principal = p + a; }
  function supplyCEI(IT asset, uint a) external { require(listed[address(asset)]); supplyBal[msg.sender] += a; asset.transferFrom(msg.sender, address(this), a); }
}'''
F = '''pragma solidity ^0.8.0;
interface IT { function transfer(address, uint) external returns (bool); function balanceOf(address) external view returns (uint); }
interface IR { function callback(bytes calldata) external; }
contract Index { IT token; mapping(address=>uint) shares; uint total; bool _l;
  modifier lock() { require(!_l); _l = true; _; _l = false; }
  function flash(address recipient, uint amt, bytes calldata data) external { uint b = token.balanceOf(address(this)); token.transfer(recipient, amt); IR(recipient).callback(data); require(token.balanceOf(address(this)) >= b); }
  function bond(uint a) external { uint s = a * total / token.balanceOf(address(this)); shares[msg.sender] += s; total += s; }
}
contract IndexSafe { IT token; mapping(address=>uint) shares; uint total; bool _l;
  modifier lock() { require(!_l); _l = true; _; _l = false; }
  function flash(address recipient, uint amt, bytes calldata data) external lock { uint b = token.balanceOf(address(this)); token.transfer(recipient, amt); IR(recipient).callback(data); require(token.balanceOf(address(this)) >= b); }
  function bond(uint a) external lock { uint s = a * total / token.balanceOf(address(this)); shares[msg.sender] += s; total += s; }
}'''
want = {('supply', 'DF_ERC777_SENDER'), ('supplyPtr', 'DF_ERC777_SENDER'), ('flash', 'DF_FLASH_UNLOCKED')}   # DF_REENTRANT_STORED removed (G94: lift 1.2, +466 Salzano)
got = set()
for name, src in (('lc.sol', S), ('f.sol', F)):
    P = Project([(name, src)]); assert P.contracts
    L = src.split('\n')
    for (p, ln), d in P.analyse().items():
        fn = re.search(r'function\s+(\w+)', L[ln - 1]).group(1)
        if name == 'f.sol' and 'IndexSafe' in '\n'.join(L[:ln]).split('contract ')[-1][:12]:
            fn = 'safe.' + fn
        for x in d & {'DF_ERC777_SENDER', 'DF_FLASH_UNLOCKED'}:
            got.add((fn, x))
for b in sorted((want - got) | (got - want)):
    print('FAIL', b, 'missing' if b in want else 'unwanted')
print('%d/%d positives, %d unwanted  (negatives: timeoutCEI, payFixed fixed token, supplyCEI, IndexSafe locked)' % (len(want & got), len(want), len(got - want)))
