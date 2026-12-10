"""acc_v12_freecredit_cases.py - hand-read cases for ACC_V12_FREE_CREDIT (sec-bit getToken-anyone).

Every body is reduced from a real source in cve_sources or DAppSCAN. The must-not-fire half is the
point: the first three are the shapes that the first version of this predicate got wrong, each found
by reading its fires on DAppSCAN rather than by guessing.

Calls the predicate directly, outside acc_v12.fires(), which swallows exceptions.
"""
import sys

sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11')
import acc_v12 as A

CASES = [
 (True, 'Amorcoin/TokenCoinExchanger/MarketCoin.getToken  (sec-bit getToken-anyone, 3 identical)', '''
function getToken(uint256 _value) returns (bool success){
    uint newTokens = _value;
    balances[msg.sender] = balances[msg.sender] + newTokens;
}'''),
 (True, 'MintableERC20.mint  - external, unguarded, credits any account (DODO external/ERC20)', '''
function mint(address account, uint256 amount) external {
    balances[account] = balances[account].add(amount);
}'''),
 (True, 'DSToken.allocateTo  - "Arbitrarily adds tokens to any account", no supply write', '''
function allocateTo(address owner, uint256 value) public {
    _balances[owner] += value;
    emit Transfer(address(this), owner, value);
}'''),
 (True, 'CashMockup.faucet  - the shape in its purest form', '''
function faucet(uint256 _amount) external {
    balances[msg.sender] = balances[msg.sender].add(_amount);
}'''),

 (False, 'TDTT.transfer  - the debit happens in a HELPER CALL, subFromBalance(msg.sender, _value)', '''
function transfer(address _to, uint256 _value) public returns (bool) {
    require(_to != address(0));
    require(_value <= balanceOf(msg.sender));
    subFromBalance(msg.sender, _value);
    balances[_to] = balances[_to].add(_value);
    Transfer(msg.sender, _to, _value);
    return true;
}'''),
 (False, 'DODOMigrationBSC.lock  - pays by claimTokens(token, msg.sender, address(this), amount)', '''
function lock(uint256 amount, address mintToBscAccount) external {
    IDODOApproveProxy(_DODO_APPROVE_PROXY_).claimTokens(_ETH_DODO_TOKEN_, msg.sender, address(this), amount);
    balances[msg.sender] = balances[msg.sender].add(amount);
    emit Lock(msg.sender, mintToBscAccount, amount);
}'''),
 (False, 'AnyswapV4ERC20.transferAndCall  - debit written as `balanceOf[s] = balance - value`', '''
function transferAndCall(address to, uint value, bytes calldata data) external returns (bool) {
    uint256 balance = balanceOf[msg.sender];
    require(balance >= value, "exceeds balance");
    balanceOf[msg.sender] = balance - value;
    balanceOf[to] += value;
    emit Transfer(msg.sender, to, value);
    return true;
}'''),
 (False, 'ordinary transfer  - debits the caller in the same body', '''
function transfer(address _to, uint256 _value) public returns (bool) {
    require(balances[msg.sender] >= _value);
    balances[msg.sender] -= _value;
    balances[_to] += _value;
    return true;
}'''),
 (False, 'deposit  - paid for in ether', '''
function deposit() public payable {
    balances[msg.sender] += msg.value;
}'''),
 (False, 'guarded issue  - owner-only is ACC_MINT territory and the centralization reading', '''
function issue(address to, uint256 amount) public onlyOwner {
    balances[to] = balances[to] + amount;
}'''),
 (False, 'unguarded mint that moves totalSupply  - ACC_MINT already covers this shape', '''
function mint(address to, uint256 amount) public {
    balances[to] += amount;
    totalSupply += amount;
}'''),
 (False, 'airdrop claim behind a one-shot flag', '''
function claim(uint256 amount) public {
    require(!claimed[msg.sender]);
    claimed[msg.sender] = true;
    balances[msg.sender] += amount;
}'''),
 (False, 'merkle-proved claim', '''
function claim(uint256 amount, bytes32[] memory proof) public {
    require(verifyMerkle(proof, keccak256(abi.encode(msg.sender, amount))));
    balances[msg.sender] += amount;
}'''),
 (False, 'internal helper  - the in-contract caller may have paid', '''
function _credit(address to, uint256 amount) internal {
    balances[to] += amount;
}'''),
 (False, 'credit of a constant, not of a parameter  - nothing the caller chooses', '''
function bonus() public {
    balances[msg.sender] += 1;
}'''),
 (False, 'getToken declaration with an empty body (the interface span in the same file)', '''
function getToken(uint256 _value) returns (bool success) {}'''),
]


def main():
    bad = 0
    for exp, name, body in CASES:
        decl, rest = A.split_decl(body)
        got = A._free_credit(decl, rest, body)
        bad += (got != exp)
        print('%s expect=%-5s got=%-5s %s' % ('PASS' if got == exp else 'FAIL', exp, got, name))
    print('\n%d/%d pass' % (len(CASES) - bad, len(CASES)))
    return bad


if __name__ == '__main__':
    sys.exit(1 if main() else 0)
