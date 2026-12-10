"""acc_v12_verifyreversed_cases.py - hand-read cases for ACC_V12_VERIFY_REVERSED (sec-bit A10).

The two must-fire shapes are sec-bit's own "bad code 1" and "bad code 2" for A10; the SoarCoin case
is their own "good code 1". The last four must-not-fire cases are the four false-positive families
that the first two versions of this predicate had, each read off its fires on a corpus rather than
imagined: SoarCoin (the ERC20 overflow idiom parsed as a comparison), bitqy (a multi-group reject
condition), NeterContract (an error-code return convention) and SynthetixDebtShare (a view function
that debits nothing).

Calls the predicate directly, outside acc_v12.fires(), which swallows exceptions.
"""
import sys

sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11')
import acc_v12 as A

CASES = [
(True,'ZEROtoken (sec-bit bad code 2)','''function transferFrom(address _from, address _to, uint256 _value) returns (bool success) {
    if (_value == 0) { return false; }
    uint256 fromBalance = balances[_from];
    uint256 allowance = allowed[_from][msg.sender];
    bool sufficientFunds = fromBalance <= _value;
    bool sufficientAllowance = allowance <= _value;
    bool overflowed = balances[_to] + _value > balances[_to];
    if (sufficientFunds && sufficientAllowance && !overflowed) {
        balances[_to] += _value; balances[_from] -= _value;
        allowed[_from][msg.sender] -= _value; return true;
    } else { return false; }
}'''),
(True,'PrayersTokenICO (bad code 2 + an owner check)','''function transferFrom(address _from, address _to, uint256 _value) returns (bool success) {
    if(msg.data.length < (3 * 32) + 4) { revert(); }
    if (msg.sender != owner) { revert(); }
    if (_value == 0) { return false; }
    uint256 fromBalance = balances[_from];
    uint256 allowance = allowed[_from][msg.sender];
    bool sufficientFunds = fromBalance <= _value;
    bool sufficientAllowance = allowance <= _value;
    bool overflowed = balances[_to] + _value > balances[_to];
    if (sufficientFunds && sufficientAllowance && !overflowed) {
        balances[_to] += _value; balances[_from] -= _value;
        allowed[_from][msg.sender] -= _value; return true;
    } else { return false; }
}'''),
(True,'FuturXe (sec-bit bad code 1)','''function transferFrom(address from, address to, uint value) returns (bool success) {
    if(balances[from] < value) return false;
    if( allowed[from][msg.sender] >= value ) return false;
    if(balances[to] + value < balances[to]) return false;
    balances[from] -= value; allowed[from][msg.sender] -= value; balances[to] += value;
    return true;
}'''),
(False,'SoarCoin - sec-bit GOOD code 1, and the overflow idiom that broke v1','''function transferFrom(address _from, address _to, uint256 _amount) returns(bool success) {
    if (balances[_from] >= _amount && allowed[_from][msg.sender] >= _amount && _amount > 0 &&
        balances[_to] + _amount > balances[_to]) {
        balances[_from] -= _amount; allowed[_from][msg.sender] -= _amount; balances[_to] += _amount;
        return true;
    } else { return false; }
}'''),
(False,'require form','''function transferFrom(address _from, address _to, uint256 _value) returns (bool) {
    require(balances[_from] >= _value);
    require(allowed[_from][msg.sender] >= _value);
    balances[_from] -= _value; balances[_to] += _value;
    allowed[_from][msg.sender] -= _value; return true;
}'''),
(False,'reject branch, correct sign','''function transferFrom(address _from, address _to, uint256 _value) returns (bool) {
    if (balances[_from] < _value) return false;
    if (allowed[_from][msg.sender] < _value) revert();
    balances[_from] -= _value; balances[_to] += _value; return true;
}'''),
(False,'amount on the left of the comparison','''function transferFrom(address _from, address _to, uint256 _value) returns (bool) {
    require(_value <= balances[_from]);
    balances[_from] -= _value; balances[_to] += _value; return true;
}'''),
(False,'negated local, correct','''function transferFrom(address _from, address _to, uint256 _value) returns (bool) {
    bool notEnough = balances[_from] < _value;
    if (notEnough) return false;
    balances[_from] -= _value; balances[_to] += _value; return true;
}'''),
(False,'a CAP check, not a sufficiency check','''function transferFrom(address _from, address _to, uint256 _value) returns (bool) {
    require(balances[_from] >= _value);
    require(balances[_to] + _value <= maxHolding);
    balances[_from] -= _value; balances[_to] += _value; return true;
}'''),
(False,'zero check','''function transferFrom(address _from, address _to, uint256 _value) returns (bool) {
    if (balances[_from] <= 0) return false;
    require(balances[_from] >= _value);
    balances[_from] -= _value; balances[_to] += _value; return true;
}'''),
(False,'internal helper','''function _move(address _from, address _to, uint256 _value) internal {
    bool ok = balances[_from] <= _value;
    if (ok) { balances[_from] -= _value; balances[_to] += _value; }
}'''),
(False, 'bitqy.transferFrom - all signs correct, in one multi-group reject condition', """
function transferFrom(address _from, address _to, uint256 _value) returns (bool success) {
    if ((balanceOf[_from] < _value) || (balanceOf[_to] + _value < balanceOf[_to])
        || (_value > allowance[_from][msg.sender]) || (frozenAccount[_from])) { return false; }
    else {
        balanceOf[_from] -= _value; allowance[_from][msg.sender] -= _value;
        balanceOf[_to] += _value; return true;
    }
}"""),
(False, 'NeterContract.transferFrom - correct signs, error-code convention `return 55;`', """
function transferFrom(address _from, address _to, uint256 _amount) returns (uint error) {
    if(balances[_from] < _amount) { return 55; }
    if(balances[_to] + _amount <= balances[_to]) { return 55; }
    if(_amount > allowed[_from][msg.sender]) { return 55; }
    balances[_from] -= _amount; balances[_to] += _amount;
    allowed[_from][msg.sender] -= _amount; return 0;
}"""),
(False, 'SynthetixDebtShare.balanceOfOnPeriod - a view function, nothing is debited', """
function balanceOfOnPeriod(address account, uint periodId) public view returns (uint) {
    uint accountPeriodHistoryCount = balances[account].length;
    for (int i = int(accountPeriodHistoryCount) - 1; i >= 0; i--) {
        if (balances[account][uint(i)].periodId <= periodId) {
            return uint(balances[account][uint(i)].amount);
        }
    }
    return 0;
}"""),
]


def main():
    bad = 0
    for exp, name, b in CASES:
        decl, rest = A.split_decl(b)
        got = A._verify_reversed(decl, rest, b)
        bad += (got != exp)
        print('%s expect=%-5s got=%-5s %s' % ('PASS' if got == exp else 'FAIL', exp, got, name))
    print('\n%d/%d pass' % (len(CASES) - bad, len(CASES)))
    return bad


if __name__ == '__main__':
    sys.exit(1 if main() else 0)
