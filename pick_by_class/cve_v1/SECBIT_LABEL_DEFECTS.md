# Label defects found in the reference dataset (sec-bit/awesome-buggy-erc20-tokens)

This project treats sec-bit as a reference, not as truth: it is a human-curated list and a human
curated it. Where the fetched Etherscan source contradicts a label, the finding is recorded here with
the evidence, and the gold rows are left UNCHANGED so that measurements stay comparable across
versions. Each entry therefore lowers the achievable ceiling for its class by one pair, and that
ceiling is stated rather than engineered away.

Nothing here is a claim that a contract is safe. It is a claim that the specific defect sec-bit names
is not present in the source Etherscan serves for that address.

---

## 0xD65960FAcb8E4a2dFcb2C2212cb2e44a02e2a57E (Soarcoin) listed under A10 verify-reverse-in-transferFrom

sec-bit's A10 definition: *"The developer wrote the opposite comparing sign when checking `allowance`
in `transferFrom()`"* (CVE-2018-10468), and its recommended "good code 1" is
`require( allowed[from][msg.sender] >= value );`.

The address appears in `raw/verify-reverse-in-transferFrom.txt` as
`0xD65960FAcb8E4a2dFcb2C2212cb2e44a02e2a57E_SoarCoin`. The verified source Etherscan serves for it
(`index.json`: name SoarCoin, compiler 0.4.16+commit.d7661dd9, 1 file, 151 lines, status ok) holds
exactly one definition of `transferFrom`, at line 99:

```solidity
function transferFrom(
    address _from,
    address _to,
    uint256 _amount
) returns(bool success) {
    if (balances[_from] >= _amount &&
        allowed[_from][msg.sender] >= _amount &&
        _amount > 0 &&
        balances[_to] + _amount > balances[_to]) {
        balances[_from] -= _amount;
        allowed[_from][msg.sender] -= _amount;
        balances[_to] += _amount;
        Transfer(_from, _to, _amount);
        return true;
    } else {
        return false;
    }
}
```

Both sufficiency comparisons are `>=` and both sit in the gate that guards the debit: this is
sec-bit's own good code. There is no reversed comparison anywhere else in the file either - every
comparison involving `balances` or `allowed` was listed and read.

Soarcoin's real defect is the one sec-bit also lists it for, C1 `centralAccount-transfer-anyone`:
`zero_fee_transaction(address _from, address _to, uint256 _amount) onlycentralAccount`, which is
CVE-2018-1000203 and the mechanism of the published Soarcoin case. That row is correct and is caught
by `ACC_V12_SPEND_NO_ALLOW`.

**Effect on the measurement.** The (transferFrom, AccessControl) gold pair for this address can never
be L1 for a reason that is in the labels, not in the rules. AccessControl's achievable L1 on
`fetch_list_v5.json` is therefore 122 of 123, not 123 of 123.

Found 2026-12-10 while writing `ACC_V12_VERIFY_REVERSED`, which fires on 76 of the 78 A10 addresses
this corpus holds. See ROOTCAUSE_LEDGER.md G30.

---

## Not a defect, recorded so it is not mistaken for one

**0xcda0f7d68eb1398d459458fa3b31751a65030e6e (XmasToken), A10.** The label is right and the rule's
miss is the rule's. Its balance and allowance signs are correct, but

```solidity
bool overflowed = balances[_to] + _value > balances[_to];
if (sufficientFunds && sufficientAllowance && !overflowed) { ...debit... }
```

`overflowed` is true when the addition does NOT overflow, and the gate requires `!overflowed`, so
the transfer succeeds only when it would overflow. That is a reversed check in the OVERFLOW guard, a
sub-shape `ACC_V12_VERIFY_REVERSED` deliberately does not cover - see its comment in acc_v12.py.

---

## 0xf121ce76c6470fa3b0a5d4240f55eff10c8b221e (EristicaICO) listed under A2 for `mint` - MY defect, not sec-bit's

This one belongs in this file because it is a wrong gold row in cve_v1, but the fault is in my own
label builder, so unlike the entries above it is REPAIRED rather than recorded and left standing.

sec-bit's A2 `totalsupply-overflow` block names one function, `mintToken`, and this contract's
`Presale.mintToken` is the genuine instance:

```solidity
function mintToken(address investor, uint256 mintedAmount) public onlyOwner {
    balanceOf[investor] += mintedAmount;
    totalSupply += mintedAmount;
    Transfer(this, investor, mintedAmount);
}
```

The gold also carried `(IntegerOU, mint)`, and `ERT.mint` is this:

```solidity
modifier icoOnly { require(msg.sender == ico); _; }

function mint(address _holder, uint _value) external icoOnly {
   require(_value != 0);
   balances[_holder] = balances[_holder].add(_value);
   totalSupply = totalSupply.add(_value);
   Transfer(0x0, _holder, _value);
}
```

`using SafeMath for uint`, so both writes revert on overflow, behind a caller check. It cannot
overflow, no human source names it, and it was counted as an anchor-recall miss that no correct rule
could ever have satisfied.

Where it came from: the vendored ADLab (EtherTokens) annotation gave every one of its 374 addresses
the SAME four function names, because all 398 advisory files in that repository are symlinks into two
umbrella files and my extractor read a whole umbrella per address. `human_gold.gold_for` then filtered
that list with `advisory.split()[0] in fn.lower()` - a substring test - so `mint` was asserted for
every mint-overflow address whose contract happened to declare anything called `mint`. Full account
and the withdrawn agreement check: ROOTCAUSE_LEDGER.md G32, `adlab_parse.py`.

**Effect on the measurement.** One pair leaves the denominator: 702 -> 701, IntegerOU 577 -> 576. L1
does not improve by catching anything; a row that was never catchable stops being counted. The
repaired labels are `fetch_list_v6.json`; `fetch_list_v5.json` is kept so every earlier number stays
reproducible.
