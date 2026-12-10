"""acc_v12_namedctor_cases.py - hand-read cases for ACC_V12_NAMED_CONSTRUCTOR (sec-bit A22).

The two must-fire bodies are the two cve_v1 cases, reduced from their Etherscan sources. The era
question the rule does NOT gate on was measured with the solc versions installed here, not recalled:
`function constructor() public { owner = msg.sender; }` compiles under 0.4.15, 0.4.21, 0.4.22 and
0.4.26 and is REJECTED by 0.5.0 with

    Error: This function is named "constructor" but is not the constructor of the contract.

so a body that compiled and carries that name is pre-0.5 by construction, and in every pre-0.5
version the function is an ordinary one.

Calls the predicate directly, outside acc_v12.fires(), which swallows exceptions.
"""
import sys

sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11')
import acc_v12 as A

CASES = [
 (True, 'MDOT (0xef7d906f, pragma ^0.4.7) - resets totalSupply and credits a fixed address', '''
function constructor() public {
    totalSupply = 5000000000000;
    balances[0xbfC729007CE9CBBE54132Fb9BFa097D80AAC791C] = 5000000000000;
}'''),
 (True, 'MultiSigTokenWallet (0xc0ffeee6, pragma ^0.4.15) - the first caller becomes the owner set', '''
function constructor(address[] _owners, uint _required)
    public
    validRequirement(_owners.length, _required)
{
    require(owners.length == 0 && required == 0);
    for (uint i = 0; i < _owners.length; i++) {
        require(!isOwner[_owners[i]] && _owners[i] != 0);
        isOwner[_owners[i]] = true;
    }
    owners = _owners;
    required = _required;
}'''),

 (False, 'the real 0.4.22+ form - no `function` keyword, so it IS the constructor', '''
constructor(address _owner) public { owner = _owner; }'''),
 (False, 'guarded: a caller cannot take it over', '''
function constructor() public onlyOwner { totalSupply = 1; }'''),
 (False, 'internal: no external caller', '''
function constructor() internal { totalSupply = 1; }'''),
 (False, 'no state write: mistyped but nothing to exploit', '''
function constructor() public { }'''),
 (False, 'the word appears, but not as this function name', '''
function init() public { emit ConstructorRan(); }'''),
 (False, 'pre-0.4.22 constructor that DOES match its contract exactly (contract MDOT)', '''
function MDOT() public { totalSupply = 5000000000000; balances[msg.sender] = totalSupply; }'''),
]


def main():
    bad = 0
    for exp, name, body in CASES:
        decl, rest = A.split_decl(body)
        got = A._named_constructor(decl, rest, body)
        bad += (got != exp)
        print('%s expect=%-5s got=%-5s %s' % ('PASS' if got == exp else 'FAIL', exp, got, name))
    print('\n%d/%d pass' % (len(CASES) - bad, len(CASES)))
    return bad


if __name__ == '__main__':
    sys.exit(1 if main() else 0)
