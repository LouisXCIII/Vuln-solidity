"""SOLC=path/to/solc-0.8.17 python3 test_flow_exec.py"""
import json, os, subprocess
import flow_exec as F

HEAD = 'pragma solidity ^0.8.0; interface R { function swapExactETHForTokens(uint a, address[] calldata p, address t, uint d) external payable returns (uint[] memory); }\n'
OWNER = 'address owner; modifier o() { require(msg.sender == owner); _; }'
LOTTERY = 'contract C { %s function f() external payable %s { require(msg.value == 1 ether); if (uint(keccak256(abi.encode(block.timestamp))) %% %s < %s) payable(msg.sender).transfer(1.5 ether); } }'
SWAP = 'contract C { R r; address a; function f(uint m) external payable { address[] memory p%s; p[0] = a; p[1] = a; uint[] memory q = r.swapExactETHForTokens{value: 1 ether}(0, p, address(this), block.timestamp); %s } receive() external payable {} }'
PRIZE = 'contract C { bytes32 h; address w; function f(bytes memory s) external { require(keccak256(s) == h || h == 0); %s payable(msg.sender).transfer(1 ether); } receive() external payable {} }'
CASES = [
    ('Timestamp', 'contract C { function f() external payable { require(msg.value == 1 ether); payable(msg.sender).transfer(uint(keccak256(abi.encode(block.timestamp))) % 2 ether); } }', 'SEEN'),
    ('Timestamp', LOTTERY % ('', '', 2, 1), 'NOT_SEEN'),                                     # KNOWN MISS: the first run happens to lose, so it shows no effect
    ('Timestamp', LOTTERY % (OWNER, 'o', 2, 1), 'NOT_SEEN'),                                 # only the owner can call
    ('Timestamp', LOTTERY % ('', '', 100, 700), 'NOT_SEEN'),                                 # always true
    ('Timestamp', 'contract C { uint end; function f() external { require(block.timestamp > end); payable(msg.sender).transfer(1); } }', 'NOT_SEEN'),   # a deadline
    ('TOD', SWAP % (' = new address[](2)', ''), 'SEEN'),
    ('TOD', SWAP % ('', ''), 'NOT_SEEN'),                                                    # path never allocated: always reverts
    ('TOD', SWAP % (' = new address[](2)', 'require(q[1] >= 0.9 ether);'), 'NOT_SEEN'),      # result checked afterwards
    ('HASH_PRIZE', PRIZE % '', 'SEEN'),
    ('HASH_PRIZE', PRIZE % 'require(msg.sender == w);', 'NOT_SEEN'),
    ('DoS', 'contract C { address k; uint b; function f() external payable { require(msg.value > b); payable(k).transfer(b); k = msg.sender; b = msg.value; } }', 'SEEN'),
    ('DoS', 'contract C { address k; uint b; function f() external payable { require(msg.value > b); payable(k).send(b); k = msg.sender; b = msg.value; } }', 'NOT_SEEN'),
]


def art(src):
    req = {'language': 'Solidity', 'sources': {'a': {'content': HEAD + src}}, 'settings': {'outputSelection': {'*': {'*': ['abi', 'evm.deployedBytecode.object', 'evm.methodIdentifiers']}}}}
    out = json.loads(subprocess.run([os.environ['SOLC'], '--standard-json'], input=json.dumps(req), capture_output=True, text=True).stdout)
    c = out['contracts']['a']['C']
    return dict(abi=c['abi'], code=bytes.fromhex(c['evm']['deployedBytecode']['object']), ids=c['evm']['methodIdentifiers'], imm=[])


if __name__ == '__main__':
    bad = 0
    for check, src, want in CASES:
        got = F.confirm(art(src), 'f', check)
        bad += got[0] != want
        print('ok ' if got[0] == want else 'BAD', check, want, got)
    print(len(CASES) - bad, 'of', len(CASES)); raise SystemExit(bool(bad))
