"""Cases for UltimateVulnerabilityAnalyzer._split_statements / _iter_code_statements (G33).

The property that matters most is the NEGATIVE one: a physical line holding a single statement
must come back byte-identical, so wiring a rule to statements cannot move a number on ordinary
formatted source. The `for` header is the case that would break the DoSGas rules, which read
`for (...; i < a.length; ...)` off one line.
"""
import os
import sys

sys.path.insert(0, '/home/user/Vuln-solidity')
os.environ.setdefault('CUDA_VISIBLE_DEVICES', '')
import vulnerability_analyzer as VA

S = VA.UltimateVulnerabilityAnalyzer._split_statements
IT = VA.UltimateVulnerabilityAnalyzer._iter_code_statements

IDENTITY = [
    'balanceOf[msg.sender] -= _value;',
    'function transfer(address _to, uint256 _value) public returns (bool) {',
    '}',
    'if (balanceOf[msg.sender] < _value) throw;',
    'for (uint i = 0; i < owners.length; i++) {',
    'for (uint256 i = 0; i < _receivers.length; i++) {',
    'require(_to != address(0));',
    'return balances[_owner];',
    'mapping (address => uint256) public balanceOf;',
    'uint c = a + b;',
    'emit Transfer(msg.sender, _to, _value);',
    'string public note = "a; b; c";',
    'modifier onlyOwner { require(msg.sender == owner); _; }'[:len('modifier onlyOwner {')],
]

SPLIT = [
    ('function mintToken(address target, uint256 mintedAmount) onlyOwner {balanceOf[target] += '
     'mintedAmount;totalSupply += mintedAmount;Transfer(0, this, mintedAmount);}',
     ['function mintToken(address target, uint256 mintedAmount) onlyOwner',
      'balanceOf[target] += mintedAmount',
      'totalSupply += mintedAmount',
      'Transfer(0, this, mintedAmount)']),
    ('function sell(uint256 amount) {if (balanceOf[msg.sender] < amount ) throw;'
     'balanceOf[this] += amount;balanceOf[msg.sender] -= amount;}',
     ['function sell(uint256 amount)',
      'if (balanceOf[msg.sender] < amount ) throw',
      'balanceOf[this] += amount',
      'balanceOf[msg.sender] -= amount']),
    ('modifier onlyOwner {if (msg.sender != owner) throw;_;}',
     ['modifier onlyOwner', 'if (msg.sender != owner) throw', '_']),
    ('a = 1; b = 2;', ['a = 1', 'b = 2']),
    # a `;` inside a string must not split
    ('x = "a;b"; y = 2;', ['x = "a;b"', 'y = 2']),
]

fails = 0
for line in IDENTITY:
    got = S(line)
    if got != [line]:
        print('IDENTITY FAIL  %r -> %r' % (line, got)); fails += 1
for line, want in SPLIT:
    got = S(line)
    if got != want:
        print('SPLIT FAIL\n  in   %r\n  want %r\n  got  %r' % (line, want, got)); fails += 1

# physical line index is preserved: the whole minified contract is line 0
src = ('function mintToken(address t, uint256 m) onlyOwner {balanceOf[t] += m;totalSupply += m;}')
idxs = {i for i, _ in IT(src)}
if idxs != {0}:
    print('LINE INDEX FAIL %r' % (idxs,)); fails += 1

# and on multi-line source each statement keeps its own line
src2 = 'function f() {\n    a += 1;\n    b += 2;\n}'
got = list(IT(src2))
want = [(0, 'function f() {'), (1, 'a += 1;'), (2, 'b += 2;'), (3, '}')]
if got != want:
    print('MULTILINE FAIL\n  want %r\n  got  %r' % (want, got)); fails += 1

print('%d/%d cases pass' % (len(IDENTITY) + len(SPLIT) + 2 - fails, len(IDENTITY) + len(SPLIT) + 2))
sys.exit(1 if fails else 0)
