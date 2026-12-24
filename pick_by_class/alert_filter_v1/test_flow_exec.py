"""SOLC=path/to/solc-0.8.17 python3 test_flow_exec.py"""
import json, os, subprocess
import flow_exec as F

HEAD = 'pragma solidity ^0.8.0; interface R { function swapExactETHForTokens(uint a, address[] calldata p, address t, uint d) external payable returns (uint[] memory); }\n'
OWNER = 'address owner; modifier o() { require(msg.sender == owner); _; }'
LOTTERY = 'contract C { %s function f() external payable %s { require(msg.value == 1 ether); if (uint(keccak256(abi.encode(block.timestamp))) %% %s < %s) payable(msg.sender).transfer(1.5 ether); } }'
SWAP = 'contract C { R r; address a; address a2; function f(uint m) external payable { address[] memory p%s; p[0] = a; p[1] = a2; uint[] memory q = r.swapExactETHForTokens{value: 1 ether}(0, p, address(this), block.timestamp); %s } receive() external payable {} }'
PRIZE = 'contract C { bytes32 h; address w; function f(bytes memory s) external { require(keccak256(s) == h || h == 0); %s payable(msg.sender).transfer(1 ether); } receive() external payable {} }'
CURVE = 'interface K { function add_liquidity(uint[2] calldata a, uint min_mint) external returns (uint); } contract C { K k; function f(uint a, uint m) external { require(m > 5 && a > 5); k.add_liquidity([a, 0], %s); } }'
CASES = [
    ('Timestamp', 'contract C { function f() external payable { require(msg.value == 1 ether); payable(msg.sender).transfer(uint(keccak256(abi.encode(block.timestamp))) % 2 ether); } }', 'SEEN'),
    ('Timestamp', LOTTERY % ('', '', 2, 1), 'SEEN'),
    ('Timestamp', LOTTERY % (OWNER, 'o', 2, 1), 'NOT_SEEN'),                                 # only the owner can call
    ('Timestamp', LOTTERY % ('', '', 100, 700), 'NOT_SEEN'),                                 # always true
    ('Timestamp', 'contract C { uint end; function f() external { require(block.timestamp > end); payable(msg.sender).transfer(1); } }', 'NOT_SEEN'),   # a deadline
    ('TOD', SWAP % (' = new address[](2)', ''), 'SEEN'),
    ('TOD', SWAP % ('', ''), 'NOT_SEEN'),                                                    # path never allocated: always reverts
    ('TOD', SWAP % (' = new address[](2)', 'require(q[1] >= 0.9 ether);'), 'NOT_SEEN'),      # result checked afterwards
    ('TOD', CURVE % '0', 'SEEN'),                                                            # venue known only from the interface in the source
    ('TOD', CURVE % 'm', 'NOT_SEEN'),                                                        # the caller sets the minimum
    ('TOD', 'contract C { R r; function f(address[] calldata p) external payable { r.swapExactETHForTokens{value: 1 ether}(0, p, msg.sender, block.timestamp); } }', 'SEEN'),   # path chosen by the caller
    ('HASH_PRIZE', PRIZE % '', 'SEEN'),
    ('HASH_PRIZE', PRIZE % 'require(msg.sender == w);', 'NOT_SEEN'),
    ('setter', 'contract C { address owner; uint fee; function g() external { require(msg.sender == owner); fee = 1; } function f(uint x) external { require(x < 100); fee = x; } }', 'SEEN'),
    ('setter', 'contract C { address owner; uint fee; function f(uint x) external { require(msg.sender == owner); fee = x; } }', 'NOT_SEEN'),
    ('auth_write', 'contract C { address o; bool done; function f() external { require(!done); done = true; o = msg.sender; } }', 'NOT_SEEN'),       # runs once
    ('auth_write', 'contract C { address o; mapping(address => uint) votes; function f(address a) external { require(a != msg.sender && votes[a] > 51); o = a; } }', 'NOT_SEEN'),   # voted
    ('eth_out', 'contract C { function f() external { payable(msg.sender).transfer(address(this).balance); } receive() external payable {} }', 'SEEN'),
    ('relayed', 'contract C { address o; uint x; constructor() { o = msg.sender; } function f() external { require(tx.origin == o); x = 1; } }', 'SEEN'),
    ('relayed', 'contract C { address o; uint x; function f() external { require(msg.sender == o); x = 1; } }', 'NOT_SEEN'),
    ('DoS', 'contract C { address k; uint b; function f() external payable { require(msg.value > b); payable(k).transfer(b); k = msg.sender; b = msg.value; } }', 'SEEN'),
    ('DoS', 'contract C { address k; uint b; function f() external payable { require(msg.value > b); payable(k).send(b); k = msg.sender; b = msg.value; } }', 'NOT_SEEN'),
]


def art(src):
    req = {'language': 'Solidity', 'sources': {'a': {'content': HEAD + src}}, 'settings': {'outputSelection': {'*': {'*': ['abi', 'evm.deployedBytecode.object', 'evm.methodIdentifiers']}}}}
    out = json.loads(subprocess.run([os.environ['SOLC'], '--standard-json'], input=json.dumps(req), capture_output=True, text=True).stdout)
    c = out['contracts']['a']['C']
    return dict(venues=F.venues([(x['abi'], x['evm']['methodIdentifiers']) for x in out['contracts']['a'].values()]), abi=c['abi'], code=bytes.fromhex(c['evm']['deployedBytecode']['object']), ids=c['evm']['methodIdentifiers'], imm=[])


if __name__ == '__main__':
    bad = 0
    for check, src, want in CASES:
        got = F.confirm(art(src), 'f', check)
        bad += got[0] != want
        print('ok ' if got[0] == want else 'BAD', check, want, got)
    print(len(CASES) - bad, 'of', len(CASES)); raise SystemExit(bool(bad))
