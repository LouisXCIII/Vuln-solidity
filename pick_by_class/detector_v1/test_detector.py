"""SOLC_DIR=DIR python3 -I test_detector.py      (DIR holds solc-v0.8.17; needs pyrevm eth-abi "eth-hash[pycryptodome]")"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import detector as D
import shapes

HEAD = '''pragma solidity 0.8.17;
interface T { function transfer(address a, uint v) external returns (bool); function balanceOf(address a) external view returns (uint); }
interface I { function transferFrom(address a, address b, uint v) external returns (bool); }
interface N { function transfer(address a, uint v) external; }
interface R { function swapExactETHForTokens(uint a, address[] calldata p, address t, uint d) external payable returns (uint[] memory); }
'''
OWNED = 'address owner; modifier o() { require(msg.sender == owner); _; } constructor() { owner = msg.sender; } '
SWAP = ('R r; address a; address b; function go(%s) external payable %s { address[] memory p = new address[](2); p[0] = a; p[1] = b; '
        'r.swapExactETHForTokens{value: msg.value}(%s, p, address(this), block.timestamp); } receive() external payable {}')
DRAW = 'function f() external payable %s { require(msg.value == 1 ether); if (uint(keccak256(abi.encode(block.timestamp))) %% 2 < 1) payable(msg.sender).transfer(1.5 ether); }'
CASES = [                                                                   # name, contract body, pids that must alert, groups
    ('dropped transfer', 'T t; function f(uint v) external { t.transfer(msg.sender, v); }', {'RET_V13_ERC20_BARE'}, {'erc20_return'}),
    ('checked transfer', 'T t; function f(uint v) external { require(t.transfer(msg.sender, v)); }', set(), set()),
    ('transfer without a return value', 'N t; function f(uint v) external { t.transfer(msg.sender, v); }', set(), set()),
    ('dropped call', 'function f(uint v) external { payable(msg.sender).call{value: v}(""); } receive() external payable {}', {'RET_V13_CALL_BARE'}, {'low_level_call'}),
    ('swap with minimum 0', SWAP % ('', '', '0'), {'TOD_V15_SWAP_ZERO'}, {'slippage'}),
    ('the same for the owner', OWNED + SWAP % ('', 'o', '0'), {'TOD_V15_SWAP_ROLE'}, {'slippage'}),
    ('the caller gives the minimum', SWAP % ('uint m', '', 'm'), set(), set()),
    ('draw by the clock', DRAW % '' + ' receive() external payable {}', {'TIME_V14_RANDOM_PAYOUT'}, {'random_payout'}),
    ('the same for the owner', OWNED + DRAW % 'o' + ' receive() external payable {}', set(), set()),
    ('open setter', OWNED + 'uint fee; uint cap; address w; function setCap(uint x) external o { cap = x; } function setW(address x) external o { w = x; } function setFee(uint x) external { fee = x; } '
     'function pay() external payable { payable(w).transfer(msg.value * fee / 100); }', {'ACC_V15_OPEN_SETTER'}, {'open_setter'}),
    ('guarded setter', OWNED + 'uint fee; uint cap; address w; function setCap(uint x) external o { cap = x; } function setW(address x) external o { w = x; } function setFee(uint x) external o { fee = x; } '
     'function pay() external payable { payable(w).transfer(msg.value * fee / 100); }', set(), set()),
    ('any call from a contract that holds approvals', 'I t0; function put(uint v) external { require(t0.transferFrom(msg.sender, address(this), v)); } function f(address t, bytes calldata d) external { (bool k, ) = t.call(d); require(k); }', {'CTU_V14_ARB_CALL'}, {'arbitrary_call'}),
    ('any call for the owner', OWNED + 'I t0; function put(uint v) external { require(t0.transferFrom(msg.sender, address(this), v)); } function f(address t, bytes calldata d) external o { (bool k, ) = t.call(d); require(k); }', set(), set()),
]


def main():
    bad = 0
    for name, body, pids, groups in CASES:
        r = D.scan(HEAD + 'contract C { %s }' % body); got = {x['pid'] for x in r['alerts']}
        ok = r['status'] == 'ok' and not r['errors'] and got == pids and {x['group'] for x in r['alerts']} == groups
        bad += not ok
        print('ok  ' if ok else 'FAIL', name, sorted(got), [] if ok else (r['status'], r['errors'], r['dropped']))
    src = HEAD + 'contract C { %s }' % CASES[0][1]
    extra = [
        ('off by default', 'DETECTOR_V1' in os.environ or D.detect(src) == []),
        ('on when asked', len(D.detect(src, on=True)) == 1),
        ('no compiler: silent, with a reason', D.scan('pragma solidity 0.3.1; contract C {}')['status'] == 'no_solc_for_pragma'),
        ('imports and a base after its child', len(D.scan(HEAD + 'import "./x.sol"; contract C is B { function f(uint v) external { t.transfer(msg.sender, v); } } contract B { T t; }')['alerts']) == 1),
        ('patches are undone', D.U.candidate_versions is D._candidates and D.ur_exec.sites is D._ur_sites),
        ('every shape is either allowed or silent, never both', not set(shapes.ALERT) & set(shapes.SILENT)),
    ]
    limits = D.FILTER_SECONDS; D.FILTER_SECONDS = 1; keep = D.unused_return_seen
    D.unused_return_seen = lambda *a: __import__('time').sleep(5)
    r = D.scan(src); extra.append(('time limit means silent', r['alerts'] == [] and [x['why'] for x in r['dropped']] == ['time limit']))
    D.FILTER_SECONDS, D.unused_return_seen = limits, keep
    if os.path.exists(os.path.join(D.HERE, 'FROZEN.json')): extra.append(('same files as FROZEN.json', D.frozen() == []))
    for name, ok in extra: bad += not ok; print('ok  ' if ok else 'FAIL', name)
    print('%d failed' % bad); return bad


if __name__ == '__main__': sys.exit(1 if main() else 0)
