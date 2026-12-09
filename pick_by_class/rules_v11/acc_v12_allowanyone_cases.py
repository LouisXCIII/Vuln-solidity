"""acc_v12_allowanyone_cases.py - hand-read cases for ACC_V12_SPEND_NO_ALLOW / _ALLOW_UNCHECKED_SUB.

Every body here is reduced from a real source in cve_sources, cve_neg_sources or DAppSCAN, not
invented. The must-NOT-fire half is the point of the file: four of them are shapes that an earlier
version of the predicate got wrong, and each cost a measurement.

It also calls the two predicates DIRECTLY, outside acc_v12.fires(), because fires() swallows every
exception. The first port of this rule referred to an undefined VIS_CLOSED; fires() turned that into
False and all ten positive cases silently "did not fire" instead of erroring.
"""
import sys

sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11')
import acc_v12 as A

S1, S2 = 'ACC_V12_SPEND_NO_ALLOW', 'ACC_V12_ALLOW_UNCHECKED_SUB'

CASES = [
 (S1, 'SoarCoin.zero_fee_transaction  (CVE-2018-1000203, sec-bit C1)', '''
function zero_fee_transaction(address _from, address _to, uint256 _amount) onlycentralAccount returns(bool success) {
    if (balances[_from] >= _amount && _amount > 0 && balances[_to] + _amount > balances[_to]) {
        balances[_from] -= _amount; balances[_to] += _amount;
        Transfer(_from, _to, _amount); return true;
    } else { return false; }
}'''),
 (S1, 'Healthureum.zero_fee_transaction  (C1, SafeMath spelling, external+modifier)', '''
function zero_fee_transaction(address _from, address _to, uint256 _amount, uint tax) external onlycentralAccount returns(bool success) {
    require(_to != 0x0 && tax >= 0);
    uint256 taxToken = Div((Mul(tax, _amount)), 10000);
    uint256 totalToken = Add(_amount, taxToken);
    require (balances[_from] >= totalToken && totalToken > 0 && balances[_to] + totalToken > balances[_to]);
    balances[_from] = Sub(balances[_from], totalToken);
    balances[_to] = Add(balances[_to], _amount);
    balances[owner] = Add(balances[owner], taxToken);
    return true;
}'''),
 (S1, 'Talentum.ForceCoinTransfer  (onlyOwner; same mechanism, not CVE-listed)', '''
function ForceCoinTransfer(address _from, address _to, uint256 amount) onlyOwner public {
    require(_from != 0x0); require(_to != 0x0); require(balanceOf[_from] >= amount);
    balanceOf[_from] -= amount; balanceOf[_to] += amount;
    Transfer(_from, _to, amount);
}'''),
 (S2, 'VRToken.transferFrom  (sec-bit A18 allowAnyone; allowance decremented, never required)', '''
function transferFrom(address _from, address _to, uint256 _value) public returns (bool success) {
    require(_to != 0x0);
    require(balances[_from] >= _value);
    require(balances[_to] + _value > balances[_to]);
    balances[_from] -= _value;
    balances[_to] += _value;
    allowed[_from][msg.sender] -= _value;
    Transfer(_from, _to, _value);
    return true;
}'''),
 (S2, 'LunaFi claimToken.transferFrom  - S2 shape under 0.8.10: fires here, ERA_PRE08_PIDS drops it', '''
function transferFrom(address from, address to, uint256 tokens) external override returns (bool success) {
    require(to != address(0), "zero");
    balances[from] = balances[from] - tokens;
    allowed[from][msg.sender] = allowed[from][msg.sender] - tokens;
    balances[to] = balances[to] + tokens;
    return true;
}'''),

 (None, 'SoarCoin.transferFrom  - the SAME contract, correct: allowance compared', '''
function transferFrom(address _from, address _to, uint256 _amount) returns(bool success) {
    if (balances[_from] >= _amount && allowed[_from][msg.sender] >= _amount && _amount > 0) {
        balances[_from] -= _amount; allowed[_from][msg.sender] -= _amount; balances[_to] += _amount;
        return true;
    } else { return false; }
}'''),
 (None, 'ZEROtoken.transferFrom  - CVE-2018-10468, comparison REVERSED but present', '''
function transferFrom(address _from, address _to, uint256 _value) returns (bool success) {
    uint256 fromBalance = balances[_from];
    uint256 allowance = allowed[_from][msg.sender];
    bool sufficientFunds = fromBalance <= _value;
    bool sufficientAllowance = allowance <= _value;
    if (sufficientFunds && sufficientAllowance) {
        balances[_to] += _value; balances[_from] -= _value; allowed[_from][msg.sender] -= _value;
        return true;
    } else { return false; }
}'''),
 (None, 'FuturXe.transferFrom  - CVE-2018-10468, reversed in an if-guard', '''
function transferFrom(address from, address to, uint value) returns (bool success) {
    if(balances[from] < value) return false;
    if(allowed[from][msg.sender] >= value) return false;
    balances[from] -= value; allowed[from][msg.sender] -= value; balances[to] += value;
    return true;
}'''),
 (None, 'Zeppelin-era StandardToken  - safeSub on the allowance THROWS, so it is enforced', '''
function transferFrom(address _from, address _to, uint _value) returns (bool success) {
    uint _allowance = allowed[_from][msg.sender];
    balances[_to] = safeAdd(balances[_to], _value);
    balances[_from] = safeSub(balances[_from], _value);
    allowed[_from][msg.sender] = safeSub(_allowance, _value);
    return true;
}'''),
 (None, 'WOWSale.transferFrom  - .sub() on the INDEXED allowance, also throws', '''
function transferFrom(address from, address to, uint256 tokens) override public returns (bool success) {
    balances[from] = balances[from].sub(tokens);
    allowed[from][msg.sender] = allowed[from][msg.sender].sub(tokens);
    balances[to] = balances[to].add(tokens);
    return true;
}'''),
 (None, 'TestToken.transferFrom  - allowance behind a struct field', '''
function transferFrom(address _from, address _to, uint256 _value) returns (bool success) {
    if (balances[_from] < _value) return false;
    if (allowed[_from]._allowed[msg.sender] < _value) return false;
    balances[_from] -= _value; balances[_to] += _value;
    allowed[_from]._allowed[msg.sender] -= _value;
    return true;
}'''),
 (None, 'CashMockup.transferFrom  - allowance keyed the wrong way round: a DIFFERENT defect', '''
function transferFrom(address _from, address _to, uint256 _amount) external returns (bool) {
    require (allowances[msg.sender][_from] >= _amount, "Insufficient approval");
    require (balances[_from] >= _amount, "Insufficient balance");
    balances[_from] = balances[_from].sub(_amount);
    balances[_to] = balances[_to].add(_amount);
    return true;
}'''),
 (None, '0x ERC721Token.transferFrom  - NFT approval vocabulary', '''
function transferFrom(address _from, address _to, uint256 _tokenId) public {
    require(_to != address(0), "ERC721_ZERO_TO_ADDRESS");
    address owner = ownerOf(_tokenId);
    require(_from == owner, "ERC721_OWNER_MISMATCH");
    address spender = msg.sender;
    require(spender == owner || isApprovedForAll(owner, spender), "ERC721_INVALID_SPENDER");
    balances[_from] -= 1;
    balances[_to] += 1;
}'''),
 (None, 'DSToken.destroy  - "do not require allowance": privileged burn, no credit to a second party', '''
function destroy(address from_, uint256 amount_) public auth stoppable {
    require(_balances[from_] >= amount_, "ds-token-insufficient-balance");
    _balances[from_] = _balances[from_].sub(amount_);
    _totalSupply = _totalSupply.sub(amount_);
}'''),
 (None, 'ERC677BridgeTokenRewardable.stake  - credit goes to a STATE address, not a parameter', '''
function stake(address _staker, uint256 _amount) external onlyStakingContract {
    require(_amount <= balances[_staker]);
    balances[_staker] = balances[_staker].sub(_amount);
    balances[stakingContract] = balances[stakingContract].add(_amount);
}'''),
 (None, 'OpenZeppelin _transfer  - internal: the in-contract caller may have checked', '''
function _transfer(address from, address to, uint256 amount) internal virtual {
    _balances[from] = _balances[from] - amount;
    _balances[to] = _balances[to] + amount;
}'''),
 (None, 'ordinary transfer  - debits msg.sender, i.e. the caller spends their own money', '''
function transfer(address _to, uint256 _value) public returns (bool) {
    require(balances[msg.sender] >= _value);
    balances[msg.sender] -= _value;
    balances[_to] += _value;
    return true;
}'''),
 (None, 'consent asserted explicitly: _from must BE the caller', '''
function transferFrom(address _from, address _to, uint256 _value) public returns (bool) {
    require(_from == msg.sender);
    balances[_from] -= _value;
    balances[_to] += _value;
    return true;
}'''),
]


def main():
    bad = 0
    for exp, name, body in CASES:
        decl, rest = A.split_decl(body)
        s1 = A._spend_no_allow(decl, rest, body)          # direct: no exception swallowing
        s2 = A._allow_unchecked_sub(decl, rest, body)
        got = S1 if s1 else (S2 if s2 else None)
        if s1 and s2:
            got = 'BOTH'
        bad += (got != exp)
        print('%s expect=%-28s got=%-28s %s'
              % ('PASS' if got == exp else 'FAIL', exp, got, name))
    print('\n%d/%d pass' % (len(CASES) - bad, len(CASES)))
    return bad


if __name__ == '__main__':
    sys.exit(1 if main() else 0)
