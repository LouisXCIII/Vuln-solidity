"""G86 cases for DF_ARBITRARY_CALL (ctx_interproc_acc): shapes re-written from ATN (2018, custom_fallback),
ChaingeFinance (2024, swap(target, callData)), a controlled delegatecall, and a helper that forwards its parameters."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ctx_interproc_acc import Project

OLD = '''pragma solidity ^0.4.24;
contract DSTok { mapping(address=>uint) _b; mapping(address=>mapping(address=>uint)) _a;
  function transferFrom(address src, address dst, uint wad) public returns (bool) {
    if (src != msg.sender) { _a[src][msg.sender] -= wad; } _b[src] -= wad; _b[dst] += wad; return true; } }
contract ATNish is DSTok {
  function transferFrom(address f, address t, uint v, bytes d, string fb) public returns (bool) {
    require(super.transferFrom(f, t, v)); t.call.value(0)(bytes4(keccak256(fb)), f, v, d); return true; } }
contract Tok { mapping(address=>uint) bal; address owner; mapping(address=>bool) allowed;
  function isContract(address a) internal view returns (bool) { uint s; assembly { s := extcodesize(a) } return s > 0; }
  function transferFrom(address f, address t, uint v, bytes d, string fb) public returns (bool) {
    bal[f] -= v; bal[t] += v;
    if (isContract(t)) { Tok r = Tok(t); r.call.value(0)(bytes4(keccak256(fb)), f, v, d); }
    return true; }
  function approveAndCall(address s, uint v, bytes x) public returns (bool) {
    require(s.call(bytes4(bytes32(sha3("receiveApproval(address,uint256,address,bytes)"))), msg.sender, v, this, x)); return true; }
  function _forward(address to, bytes data) internal returns (bool) { return to.call.value(msg.value)(data); }
  function forward(address to, bytes data) public payable returns (bool) { require(to != 0x0); return _forward(to, data); }
  function execWhitelisted(address to, bytes data) public { require(allowed[to]); to.call(data); }
  function execOwner(address to, bytes data) public { require(msg.sender == owner); to.call(data); }
}'''
NEW = '''pragma solidity ^0.8.0;
library Address { function functionCall(address t, bytes memory d, string memory) internal returns (bytes memory) { (bool ok, bytes memory r) = t.call(d); require(ok); return r; } }
interface IERC20 { function transferFrom(address,address,uint) external returns (bool); }
contract Proxy { using Address for address; address impl;
  function swap(address token, uint amount, address target, bytes calldata callData) external {
    require(target != address(this) && target != address(0));
    IERC20(token).transferFrom(msg.sender, address(this), amount);
    target.functionCall(callData, "fail"); }
  function exec(address lib, bytes calldata d) external { (bool ok,) = lib.delegatecall(d); require(ok); }
  function multicall(bytes[] calldata d) external { for (uint i; i < d.length; i++) { (bool ok,) = address(this).delegatecall(d[i]); require(ok); } }
  function notify(address who, uint v) external { (bool ok,) = who.call(abi.encodeWithSelector(0x12345678, v)); require(ok); }
}'''
want = {('OLD', 'transferFrom'), ('OLD', 'transferFrom#2'), ('OLD', 'forward'), ('NEW', 'swap'), ('NEW', 'exec')}
got = set()
for tag, src in (('OLD', OLD), ('NEW', NEW)):
    P = Project([(tag, src)])
    assert P.contracts, tag + ' does not parse'
    L = src.split('\n')
    for (p, ln), d in P.analyse().items():
        if 'DF_ARBITRARY_CALL' in d:
            import re
            nm = re.search(r'function\s+(\w+)', L[ln - 1]).group(1)
            got.add((tag, nm + '#2') if (tag, nm) in got else (tag, nm))
bad = (want - got) | (got - want)
for b in sorted(bad):
    print('FAIL', b, 'want' if b in want else 'unwanted')
print('%d/%d positives, %d unwanted  (negatives: approveAndCall, execWhitelisted, execOwner, multicall, notify)'
      % (len(want & got), len(want), len(got - want)))
