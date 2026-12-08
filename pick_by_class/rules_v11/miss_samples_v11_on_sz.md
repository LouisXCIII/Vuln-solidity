# Miss samples - v11_on_sz

An L1 miss: an annotated function where no anchor of its class fired. `wrong_class` means some other
class's anchor did fire (the region was found, the class was named wrongly); `no_anchor` means nothing
fired at all. Complete index: `miss_registry_v11_on_sz.tsv.gz`.

| class | wrong_class | no_anchor | total |
|---|---:|---:|---:|
| DoS | 117 | 9 | 126 |
| Timestamp | 12 | 27 | 39 |
| IntegerOU | 13 | 24 | 37 |
| AccessControl | 18 | 8 | 26 |
| UnusedReturn | 8 | 10 | 18 |
| Reentrancy | 14 | 3 | 17 |
| TOD | 8 | 1 | 9 |

---

## DoS / wrong_class - 117

**0x5906db495c9f27f73a9c46790cc79d860a6e9b5d.sol :: FunctionDefinition** L658-678, fired=IntegerOU|Reentrancy|UnusedReturn

```solidity
    658     function executeRuling(uint _transactionID, uint _ruling) internal {
    659         Transaction storage transaction = transactions[_transactionID];
    660         require(_ruling <= AMOUNT_OF_CHOICES, "Invalid ruling.");
    664         if (_ruling == SENDER_WINS) {
>>  665             transaction.sender.send(transaction.senderFee + transaction.amount);
    666         } else if (_ruling == RECEIVER_WINS) {
    667             transaction.receiver.send(transaction.receiverFee + transaction.amount);
    668         } else {
>>  669             uint split_amount = (transaction.senderFee + transaction.amount) / 2;
>>  670             transaction.sender.send(split_amount);
>>  671             transaction.receiver.send(split_amount);
    672         }
    674         transaction.amount = 0;
    675         transaction.senderFee = 0;
    676         transaction.receiverFee = 0;
    677         transaction.status = Status.Resolved;
    678     }
```

**0x4a2c5a2c189fa9a9d69f7ae4265a4c83224fd15d.sol :: FunctionDefinition** L269-280, fired=DoSGas|IntegerOU|Timestamp

```solidity
    269     function getCoinAge(address _address, uint _now) internal returns (uint _coinAge) {
    270         if(transferIns[_address].length <= 0) return 0;
>>  272         for (uint i = 0; i < transferIns[_address].length; i++){
    273             if( _now < uint(transferIns[_address][i].time).add(stakeMinAge) ) continue;
    275             uint nCoinSeconds = _now.sub(uint(transferIns[_address][i].time));
    276             if( nCoinSeconds > stakeMaxAge ) nCoinSeconds = stakeMaxAge;
    278             _coinAge = _coinAge.add(uint(transferIns[_address][i].amount) * nCoinSeconds.div(1 days));
    279         }
    280     }
```

**0x1722a1c1c82298809f7f71d113695845c110195a.sol :: FunctionDefinition** L418-442, fired=AccessControl|DoSGas|Reentrancy|UnusedReturn

```solidity
    418     function WithdrawAllFees() onlyOwner public {
    421         uint256 x = _systemReserves[0x0];
    422         if(x > 0 && x <= address(this).balance) {
    423             _systemReserves[0x0] = 0;
    424             msg.sender.transfer(_systemReserves[0x0]);
    425         }
    428         address ta;
    429         ERC20Interface token;
>>  430         for(uint256 i = 0; i < _listedReserves.length; i++) {
    431             ta = _listedReserves[i];
    432             if(_systemReserves[ta] > 0)
    433             {
    434                 x = _systemReserves[ta];
    435                 _systemReserves[ta] = 0;
    437                 token = ERC20Interface(ta);
    438                 token.transfer(msg.sender, x);
    439             }
```

**0x503eb1b5976212a7970cd1d05dd4a08a3ef95267.sol :: FunctionDefinition** L906-916, fired=DoSGas

```solidity
    906     function stra2cbor(string[] arr) internal pure returns (bytes) {
    907         safeMemoryCleaner();
    908         Buffer.buffer memory buf;
    909         Buffer.init(buf, 1024);
    910         buf.startArray();
>>  911         for (uint i = 0; i < arr.length; i++) {
    912             buf.encodeString(arr[i]);
    913         }
    914         buf.endSequence();
    915         return buf.buf;
    916     }
```

**0x503eb1b5976212a7970cd1d05dd4a08a3ef95267.sol :: FunctionDefinition** L918-928, fired=DoSGas

```solidity
    918     function ba2cbor(bytes[] arr) internal pure returns (bytes) {
    919         safeMemoryCleaner();
    920         Buffer.buffer memory buf;
    921         Buffer.init(buf, 1024);
    922         buf.startArray();
>>  923         for (uint i = 0; i < arr.length; i++) {
    924             buf.encodeBytes(arr[i]);
    925         }
    926         buf.endSequence();
    927         return buf.buf;
    928     }
```


---

## Timestamp / no_anchor - 27

**0xe7b51de1f0bd5cd784fdd471ed4a79a7822a5a74.sol :: FunctionDefinition** L87-93, fired=(none)

```solidity
     87   function lock() public onlyOwner returns (bool){
     88   	require(!isLocked);
     89   	require(tokenBalance() > 0);
     90   	start_time = now;
>>   91   	end_time = start_time.add(fifty_two_weeks);
     92   	isLocked = true;
     93   }
```

**0xd45b6c680fe0f8b0410d7924d9b74663c0b2b00c.sol :: FunctionDefinition** L24-29, fired=(none)

```solidity
     24   function div(uint256 a, uint256 b) internal pure returns (uint256) {
>>   28     return a / b;
     29   }
```

**0x24eb6f844c51006eae05f50986e8ed67a884e97f.sol :: FunctionDefinition** L375-378, fired=(none)

```solidity
    375   function setEnd(uint newEnd) public onlyOwner {
>>  376     require(start < newEnd);
    377     end = newEnd;
    378   }
```

**0xeb36a7650ef32f0643d39cf5b7fcefd4319febb9.sol :: FunctionDefinition** L577-581, fired=(none)

```solidity
    577     function seal() public notSealed onlyOperator {
    578         require(milestones.length > 0);
    579         require(token.balanceOf(address(this)) >= totalToken);
>>  580         sealTimestamp = now;
    581     }
```

**0xe18fa7b1e1a7af9b338d3fb89c23a83d0c2e4b5d.sol :: FunctionDefinition** L410-442, fired=(none)

```solidity
    410   function CrowdsaleBase(address _token, PricingStrategy _pricingStrategy, address _multisigWallet, uint _start, uint _e
    412     owner = msg.sender;
    414     token = FractionalERC20(_token);
    416     setPricingStrategy(_pricingStrategy);
    418     multisigWallet = _multisigWallet;
    419     if(multisigWallet == 0) {
    420         throw;
    421     }
    423     if(_start == 0) {
    424         throw;
    425     }
    427     startsAt = _start;
    429     if(_end == 0) {
    430         throw;
    431     }
```


---

## IntegerOU / no_anchor - 24

**0xea5478ed353bed393e07557d19e6c32723b4374e.sol :: FunctionDefinition** L33-40, fired=(none)

```solidity
     33     function transfer(address _to, uint256 _value) {
     34         if (_to == 0x0) throw;
     35         if (balanceOf[msg.sender] < _value) throw;
     36         if (balanceOf[_to] + _value < balanceOf[_to]) throw;
>>   37         balanceOf[msg.sender] -= _value;
>>   38         balanceOf[_to] += _value;
     39         Transfer(msg.sender, _to, _value);
     40     }
```

**0xea5478ed353bed393e07557d19e6c32723b4374e.sol :: FunctionDefinition** L60-70, fired=(none)

```solidity
     60     function transferFrom(address _from, address _to, uint256 _value) returns (bool success) {
     61         if (_to == 0x0) throw;
     62         if (balanceOf[_from] < _value) throw;
     63         if (balanceOf[_to] + _value < balanceOf[_to]) throw;
     64         if (_value > allowance[_from][msg.sender]) throw;
>>   65         balanceOf[_from] -= _value;
>>   66         balanceOf[_to] += _value;
     67         allowance[_from][msg.sender] -= _value;
     68         Transfer(_from, _to, _value);
     69         return true;
     70     }
```

**0xcb65fcd12896d7bfd486e2695396050478fafd3a.sol :: FunctionDefinition** L229-246, fired=(none)

```solidity
    229   function transferFrom(
    230     address _from,
    231     address _to,
    232     uint256 _value
    233   )
    234     public
    235     returns (bool)
    236   {
    237     require(_to != address(0));
    238     require(_value <= balances[_from]);
    239     require(_value <= allowed[_from][msg.sender]);
>>  241     balances[_from] = balances[_from].sub(_value);
    242     balances[_to] = balances[_to].add(_value);
    243     allowed[_from][msg.sender] = allowed[_from][msg.sender].sub(_value);
    244     emit Transfer(_from, _to, _value);
    245     return true;
    246   }
```

**0x043a0f6f167c81d6bc22066c0525fe88a2da3c5a.sol :: FunctionDefinition** L17-19, fired=(none)

```solidity
     17 	function div(uint256 a, uint256 b) internal pure returns (uint256) {
>>   18 		return a / b;
     19 	}
```

**0xd45b6c680fe0f8b0410d7924d9b74663c0b2b00c.sol :: FunctionDefinition** L24-29, fired=(none)

```solidity
     24   function div(uint256 a, uint256 b) internal pure returns (uint256) {
>>   28     return a / b;
     29   }
```


---

## AccessControl / wrong_class - 18

**0x5ca7099611020d9234c7191c7b066779128e715c.sol :: FunctionDefinition** L297-299, fired=DoS|DoSGas

```solidity
    297   function() payable {
>>  298     owner.transfer(msg.value);
    299   }
```

**0xb27fb8de974414142e7f3e2b60b6920462f2f78e.sol :: FunctionDefinition** L310-313, fired=DoSGas

```solidity
    310     function () payable
    311     {
>>  312         buyTokens(msg.sender);
    313     }
```

**0xbf18f246b9301f231e9561b35a3879769bb46375.sol :: FunctionDefinition** L361-363, fired=DoSGas

```solidity
    361     function () payable {
>>  362         buyTokens(msg.sender);
    363     }
```

**0x2d6cb85e108326a8bbb72ca6f3c9f0f3c7f53638.sol :: FunctionDefinition** L64-75, fired=DoS|UnusedReturn

```solidity
>>   64     function withdraw_privatefund(bool _withdraw_en) afterDeadline onlyCreator{
     65         if (_withdraw_en){
     66             beneficiary.send(amountRaised);
     67             FundTransfer(beneficiary, amountRaised, false);
     68         } else {
     69             FundTransfer(0, 11, false);
>>   70             for (uint i = 0; i < funders.length; ++i) {
>>   71               funders[i].addr.send(funders[i].amount);
     72               FundTransfer(funders[i].addr, funders[i].amount, false);
     73             }
     74         }
     75     }
```

**0x059468db0af9a1c0079ee0fc1d5773aec585cc72.sol :: FunctionDefinition** L277-284, fired=Reentrancy

```solidity
    277     function withdrawDividends (){
>>  280         msg.sender.transfer(balanceOf[ msg.sender ]);
    281         balanceOf[ msg.sender ] = 0;
    284     }
```


---

## Reentrancy / wrong_class - 14

**0x641074844a0dd00042347161f830346bdfe348bc.sol :: FunctionDefinition** L23-27, fired=UnusedReturn

```solidity
     23     function withdraw(uint amount) onlyOwner {
     24         uint depo = deposits[msg.sender];
     25         if( amount <= depo && depo > 0 )
>>   26             msg.sender.send(amount);
     27     }
```

**0x04666cdf77621dbee1b21988739dd3c12620a719.sol :: FunctionDefinition** L148-155, fired=DoSGas|IntegerOU|UnusedReturn

```solidity
    148 	function() payable public {
    150 		uint a = getUint(msg.sender);
    151 		setUint(msg.sender, a + msg.value);
>>  152 		admin.send(msg.value * adminPerc / 100);
>>  153 		owner.send(this.balance);
    154 		emit ReceivedPayment(msg.sender, msg.value);
    155 	}
```

**0x1184da746d4efa0b2717388af7d32aca963f2a69.sol :: FunctionDefinition** L214-226, fired=DoS|DoSGas|Timestamp

```solidity
    214     function () public payable {
>>  215         require(now >= startDate && now <= endDate);
    216         uint tokens;
    217         if (now <= bonusEnds) {
    218             tokens = msg.value * 110;
    219         } else {
    220             tokens = msg.value * 100;
    221         }
    222         balances[msg.sender] = safeAdd(balances[msg.sender], tokens);
    223         _totalSupply = safeAdd(_totalSupply, tokens);
    224         Transfer(address(0), msg.sender, tokens);
>>  225         owner.transfer(msg.value);
    226     }
```

**0x129823d44af3dc25670c02f06f4ae2d3630c7890.sol :: FunctionDefinition** L465-468, fired=AccessControl|DoS

```solidity
    465     function withdrawEther() onlyOwner public {
    466         address addr = this;
>>  467         owner.transfer(addr.balance);
    468     }
```

**0xf894f2e0b3fe9e33cce6057e4988569a70ce5caf.sol :: FunctionDefinition** L230-244, fired=AccessControl|DoS

```solidity
    230     function buyTokens(address _investor) public payable returns (uint256){
    231         require(_investor != address(0));
    232         require(saleToken == true);
    233         address wallet = owner;
    234         uint256 weiAmount = msg.value;
    235         uint256 tokens = validPurchaseTokens(weiAmount);
    236         if (tokens == 0) {revert();}
    237         weiRaised = weiRaised.add(weiAmount);
    238         tokenAllocated = tokenAllocated.add(tokens);
    239         mint(_investor, tokens, owner);
>>  241         TokenPurchase(_investor, weiAmount, tokens);
    242         wallet.transfer(weiAmount);
    243         return tokens;
    244     }
```


---

## IntegerOU / wrong_class - 13

**0xa577db7575a197ea811a31bb7600fc47d3a44df7.sol :: FunctionDefinition** L161-217, fired=AccessControl

```solidity
    161     function withdraw()
    162         public
    163     {
    164         uint256 _blockNo = block.number;
    165         uint256 _leaveWithdraw = invested_m[msg.sender].maxWithdraw.sub(invested_m[msg.sender].canWithdraw);
    166         uint256 _blockSub;
    168         if (_blockNo < startBlockNo)
    169         {
    170             _blockSub = 0;
    171         } else {
    172             if (invested_m[msg.sender].atBlock < startBlockNo)
    173             {
    174                 _blockSub = _blockNo.sub(startBlockNo);
    175             } else {
    176                 _blockSub = _blockNo.sub(invested_m[msg.sender].atBlock);
    177             }
    178         }
>>  180         uint256 _canAmount = ((invested_m[msg.sender].amount.mul(5) / 100).mul(_blockSub) / 5900);
    182         if (_canAmount > _leaveWithdraw)
```

**0xed5a90efa30637606ddaf4f4b3d42bb49d79bd4e.sol :: FunctionDefinition** L427-438, fired=Timestamp

```solidity
    427     function isUnderLimit(uint amount)
    428         internal
    429         returns (bool)
    430     {
    431         if (now > lastDay + 24 hours) {
    432             lastDay = now;
    433             spentToday = 0;
    434         }
>>  435         if (spentToday + amount > dailyLimit || spentToday + amount < spentToday)
    436             return false;
    437         return true;
    438     }
```

**0x8803fb0582b4b4f7028690f9a5b81f14adb473d3.sol :: FunctionDefinition** L26-30, fired=TOD

```solidity
>>   26     function approve(address _spender, uint256 _value)
     27         returns (bool success) {
     28         allowance[msg.sender][_spender] = _value;
     29         return true;
     30     }
```

**0x09e75a808c0e4f099de0eb338e4816decf9a7683.sol :: FunctionDefinition** L810-833, fired=DoS

```solidity
    810     function reissueAsset(bytes32 _symbol, uint _value) onlyOneOfOwners(_symbol) public returns(uint) {
    812         if (_value == 0) {
    813             return _error(CHRONOBANK_PLATFORM_INVALID_VALUE);
    814         }
    815         Asset storage asset = assets[_symbol];
    817         if (!asset.isReissuable) {
    818             return _error(CHRONOBANK_PLATFORM_CANNOT_REISSUE_FIXED_ASSET);
    819         }
>>  821         if (asset.totalSupply + _value < asset.totalSupply) {
    822             return _error(CHRONOBANK_PLATFORM_SUPPLY_OVERFLOW);
    823         }
    824         uint holderId = getHolderId(msg.sender);
    825         asset.wallets[holderId].balance = asset.wallets[holderId].balance.add(_value);
    826         asset.totalSupply = asset.totalSupply.add(_value);
    830         ChronoBankPlatformEmitter(eventsHistory).emitIssue(_symbol, _value, _address(holderId));
    831         _proxyTransferEvent(0, holderId, _value, _symbol);
```

**0x5b2db92a43aa86fff2d9a3696a7ee264d03fc907.sol :: FunctionDefinition** L756-770, fired=Reentrancy

```solidity
    756     function process() public onlyApplicationEntity {
>>  757         for(uint8 i = 0; i < ActiveProposalNum; i++) {
    759             if(
    760                 getProposalType(ActiveProposalIds[i]) == getActionType("PROJECT_DELISTING") ||
    761                 getProposalType(ActiveProposalIds[i]) == getActionType("AFTER_COMPLETE_CODE_UPGRADE")
    762             ) {
    763                 ProcessVoteTotals( ActiveProposalIds[i], VoteCountPerProcess );
    764             } else {
    766                 tryEndVoting(ActiveProposalIds[i]);
    767             }
    769         }
    770     }
```


---

## Timestamp / wrong_class - 12

**0xe3fa177acecfb86721cf6f9f4206bd3bd672d7d5.sol :: FunctionDefinition** L168-175, fired=DoSGas

```solidity
    168     function () external payable {
>>  170         if (!validPurchase()){
    171             refundFunds(msg.sender);
    172         }
    174         tokensale(msg.sender);
    175     }
```

**0x5b7e1eb8623e7d71572254b92dff0c5ac5d21950.sol :: FunctionDefinition** L245-261, fired=AccessControl|DoS|DoSGas|IntegerOU

```solidity
    245     function refund(address[] _to) public ownerOnly{
    246         require(_to.length > 0  && _to.length < 10000 );
    247         for(uint16 i = 0; i < _to.length ;i++){
    248             if(pendingBalanceMap[_to[i]] > 0 && withdrawYOOMap[_to[i]] == 0 && totalBuyerETHMap[_to[i]] > 0 && totalBuyM
    249                  if(totalBuyerETHMap[_to[i]] <= this.balance){
    250                 _to[i].transfer(totalBuyerETHMap[_to[i]]);
    251                 tatalEthFromBuyer = tatalEthFromBuyer - totalBuyerETHMap[_to[i]];
    252                 leftICOTokens = leftICOTokens + pendingBalanceMap[_to[i]];
    253                 totalBuyerETHMap[_to[i]] = 0;
    254                 pendingBalanceMap[_to[i]] = 0;
    255                 totalBuyMap[_to[i]] = 0;
    257                  }
    258             }
    260         }
    261     }
```

**0xba5a17c1af87193b1c2bb1d8e28b1f9ca80332fc.sol :: FunctionDefinition** L792-837, fired=IntegerOU

```solidity
    792     function internalAddInterest(Loan storage loan, uint256 timestamp) internal {
>>  793         if (timestamp > loan.interestTimestamp) {
    794             uint256 newInterest = loan.interest;
    795             uint256 newPunitoryInterest = loan.punitoryInterest;
    797             uint256 newTimestamp;
    798             uint256 realDelta;
    799             uint256 calculatedInterest;
    801             uint256 deltaTime;
    802             uint256 pending;
    804             uint256 endNonPunitory = min(timestamp, loan.dueTime);
    805             if (endNonPunitory > loan.interestTimestamp) {
    806                 deltaTime = endNonPunitory - loan.interestTimestamp;
    808                 if (loan.paid < loan.amount) {
    809                     pending = loan.amount - loan.paid;
    810                 } else {
    811                     pending = 0;
    812                 }
```

**0x549b38e8e5fb1ba4acd4187d8b7c8a04deb53206.sol :: FunctionDefinition** L49-54, fired=DoS

```solidity
     49     function requestAllowance() onlyAdminOrOwner {
>>   50         require(allowsAllowance());
     52         lastAllowancePaymentTimestamp = now;
     53         admin.transfer(dailyAdminAllowance);
     54     }
```

**0xc5311ed6b7b48b7be5bed01ea75ff5eb9f3335ba.sol :: FunctionDefinition** L42-54, fired=IntegerOU

```solidity
     42 		function transferFrom(address from, address to, uint256 value)
     43 			public
     44 			returns (bool success)
     45 		{
     46 			require(value <= balanceOf[from]);
     47 			require(value <= allowance[from][msg.sender]);
     49 			balanceOf[from] -= value;
>>   50 			balanceOf[to] += value;
     51 			allowance[from][msg.sender] -= value;
     52 			emit Transfer(from, to, value);
     53 			return true;
     54 		}
```


---

## UnusedReturn / no_anchor - 10

**0xc4af56cd5254aef959d4bce2f75874007808b701.sol :: FunctionDefinition** L88-94, fired=(none)

```solidity
     88     function withdraw(uint256 _value) onlyOwner returns (bool ok)
     89     {
     90         if(this.balance >= _value) {
>>   91             return owner.send(_value);
     92         }
     93         UpdateEvent();
     94     }
```

**0xa59c52c477c6aa13b7e30e382ffc848acd311c40.sol :: FunctionDefinition** L41-49, fired=(none)

```solidity
     41     function executeCall(address to, uint256 value, bytes data, uint256 txGas)
     42         internal
     43         returns (bool success)
     44     {
     46         assembly {
>>   47             success := call(txGas, to, value, add(data, 0x20), mload(data), 0, 0)
     48         }
     49     }
```

**0xa59c52c477c6aa13b7e30e382ffc848acd311c40.sol :: FunctionDefinition** L51-59, fired=(none)

```solidity
     51     function executeDelegateCall(address to, bytes data, uint256 txGas)
     52         internal
     53         returns (bool success)
     54     {
     56         assembly {
>>   57             success := delegatecall(txGas, to, add(data, 0x20), mload(data), 0, 0)
     58         }
     59     }
```

**0x90263ea5c57dc6603ca7202920735a6e31235bb9.sol :: FunctionDefinition** L746-765, fired=(none)

```solidity
    746     function _noThrowCall(
    747         address _contract,
    748         bytes _data
    749     ) internal returns (uint256 success, bytes32 result) {
    750         assembly {
    751             let x := mload(0x40)
>>  753             success := call(
    754                             gas,
    755                             _contract,
    756                             0,
    757                             add(0x20, _data),
    758                             mload(_data),
    759                             x,
    760                             0x20
    761                         )
    763             result := mload(x)
    764         }
    765     }
```

**0x2db04424b217eece1eb416f675d310b2aae21d49.sol :: FunctionDefinition** L69-74, fired=(none)

```solidity
     69   function withdraw( uint amount ) onlyOwner returns (bool) {
     70     if (amount <= this.balance)
>>   71       return owner.send( amount );
     73     return false;
     74   }
```


---

## DoS / no_anchor - 9

**0xe18fa7b1e1a7af9b338d3fb89c23a83d0c2e4b5d.sol :: FunctionDefinition** L410-442, fired=(none)

```solidity
    410   function CrowdsaleBase(address _token, PricingStrategy _pricingStrategy, address _multisigWallet, uint _start, uint _e
    412     owner = msg.sender;
    414     token = FractionalERC20(_token);
    416     setPricingStrategy(_pricingStrategy);
    418     multisigWallet = _multisigWallet;
    419     if(multisigWallet == 0) {
    420         throw;
    421     }
    423     if(_start == 0) {
    424         throw;
    425     }
    427     startsAt = _start;
    429     if(_end == 0) {
    430         throw;
    431     }
```

**0x0568521a4a285673f415a79f31cf79ca1761f981.sol :: FunctionDefinition** L261-270, fired=(none)

```solidity
    261   function decreaseApproval(address _spender, uint _subtractedValue) public returns (bool) {
>>  262     uint oldValue = allowed[msg.sender][_spender];
    263     if (_subtractedValue > oldValue) {
    264       allowed[msg.sender][_spender] = 0;
    265     } else {
    266       allowed[msg.sender][_spender] = oldValue.sub(_subtractedValue);
    267     }
    268     Approval(msg.sender, _spender, allowed[msg.sender][_spender]);
    269     return true;
    270   }
```

**0x3219663cbd7a5b39a9f2be3f23d07e3ce0eb6d58.sol :: FunctionDefinition** L501-510, fired=(none)

```solidity
    501     function getTransactionCount(bool pending, bool executed)
    502     public
    503     constant
    504     returns (uint count)
    505     {
>>  506         for (uint i = 0; i < transactionCount; i++)
    507         if (pending && !transactions[i].executed
    508         || executed && transactions[i].executed)
    509         count += 1;
    510     }
```

**0xfe878b9e30eaf414fcb6c4d89e3df8a7e094ee4a.sol :: FunctionDefinition** L1981-1988, fired=(none)

```solidity
   1981     function getHolderAddresses(bytes32 _externalHolderId) public view returns (address[] _addresses) {
   1982         HoldersData storage _holderData = holders[holderIndex[_externalHolderId]];
   1983         uint _addressesCount = _holderData.holderAddressCount;
   1984         _addresses = new address[](_addressesCount);
>> 1985         for (uint _holderAddressIdx = 0; _holderAddressIdx < _addressesCount; ++_holderAddressIdx) {
   1986             _addresses[_holderAddressIdx] = _holderData.index2Address[_holderAddressIdx + 1];
   1987         }
   1988     }
```

**0x5b2db92a43aa86fff2d9a3696a7ee264d03fc907.sol :: FunctionDefinition** L772-779, fired=(none)

```solidity
    772     function hasRequiredStateChanges() public view returns (bool) {
>>  773         for(uint8 i = 0; i < ActiveProposalNum; i++) {
    774             if( needsProcessing( ActiveProposalIds[i] ) ) {
    775                 return true;
    776             }
    777         }
    778         return false;
    779     }
```


---

## UnusedReturn / wrong_class - 8

**0x7a2ed6b8566e0a0a1342ffc56dc952cbe329a12b.sol :: FunctionDefinition** L240-289, fired=AccessControl|DoS|IntegerOU|Reentrancy

```solidity
    240   function purchase(uint256 _tokenId , address _referredBy) public payable notContract notPaused easyOnGas  {
    242     address oldOwner = tikiIndexToOwner[_tokenId];
    243     address newOwner = msg.sender;
    245     uint256 currentPrice = priceOf(_tokenId);
    248     require(oldOwner != newOwner);
    251     require(_addressNotNull(newOwner));
    254     require(msg.value >= currentPrice);
    256     uint256 previousOwnerGets = SafeMath.mul(SafeMath.div(currentPrice,increaseRatePercent),previousOwnerPercent);
    257     uint256 exchangeTokensAmount = SafeMath.mul(SafeMath.div(currentPrice,increaseRatePercent),exchangeTokenPercent);
    258     uint256 devFeeAmount = SafeMath.mul(SafeMath.div(currentPrice,increaseRatePercent),devFeePercent);
    259     uint256 bagHolderFundAmount = SafeMath.mul(SafeMath.div(currentPrice,increaseRatePercent),bagHolderFundPercent);
    260     uint256 godTikiGets = SafeMath.mul(SafeMath.div(currentPrice,increaseRatePercent),godTikiPercent);
```

**0x37ba8c2a3d44dfc78bfdde70c52b64a7ddd31575.sol :: FunctionDefinition** L205-258, fired=AccessControl|DoS|DoSGas|IntegerOU|Timestamp

```solidity
    205 	function buy(uint256 id) public payable
    206 	{
>>  207 		require(msg.sender == tx.origin);
    208 		require(id < heaps.length);
    209 		require(msg.value >= heaps[id].ticket);
    210 		require(msg.sender != address(0));
    211 		require(msg.sender != address(this));
    212 		require(msg.sender != address(master));
    213 		require(msg.sender != address(owner));
    215 		bytes32 hash;
    217 		uint256 index;
    219 		uint256 val;
    221 		bool res;
    223 		uint256 bonus_val;
    226 		val = heaps[id].ticket.sub(heaps[id].fee).sub(MASTER_FEE).sub(heaps[id].bonus_fee).div(10);
```

**0x1f4a9567c1f98a8c9d7f026827f099b41a2e54d6.sol :: FunctionDefinition** L100-106, fired=CallToUnknown|Reentrancy

```solidity
    100     function sendEther(address _receiver, uint256 _amount) external payable onlyAuthorized returns(bool) {
    101         if (isPayable == false) {
    102 	        revert();
    103 	    }
>>  105         return _receiver.call.value(_amount)();
    106     }
```

**0xb90b493864d030c81335f40a5892bd8b1a0c6562.sol :: FunctionDefinition** L478-490, fired=IntegerOU

```solidity
    478     function _tryPushFunds(uint256 _tokenId, address _to, uint256 _amount) internal {
>>  481         bool success = _to.send(_amount);
    482         if (!success) {
    485             totalLostAndFoundBalance = totalLostAndFoundBalance + _amount;
    488             emit PushFundsFailed(_tokenId, _to, _amount);
    489         }
    490     }
```

**0x98f0485cdd22710a9a923e616567eadfe62e258e.sol :: FunctionDefinition** L188-205, fired=AccessControl|IntegerOU

```solidity
    188 	function receivePaymentForGoodsSoldEarly()  onlyExporter returns (bool){
    190 		if(bankersAcceptanceOfDeal==true && exporterAcceptedIBankDraft == true){
    192 			exporterReceivedPayment= true;
    193 			BAInvestor = importerBanker;
    194 			uint transAmount =  currentLiquidInDeal - gasPrice;
>>  195 			if(tx.origin.send(transAmount)){
    196 				currentLiquidInDeal = currentLiquidInDeal - transAmount;
    197 				return true;
    198 			}
    199 			else{
    200 				return false;
    201 			}
    202 		}
    204 		return false;
    205 	}
```


---

## AccessControl / no_anchor - 8

**0xcf095a3d364a89e086f0f271b39887ebc5dab210.sol :: FunctionDefinition** L23-29, fired=(none)

```solidity
     23     function NanoBitcoin() public {
>>   24         balanceOf[msg.sender] = 21000000000000000000000000000;
     25         totalSupply = 21000000000000000000000000000000000000;
     26         name = "NanoBitcoin";
     27         symbol = "NBTC";
     28         decimals = 18;
     29     }
```

**0x2b34ebda72bade6e6e91883ca67eb23484b045fb.sol :: FunctionDefinition** L228-244, fired=(none)

```solidity
    228   function kn0Token(uint256 _initialAmount, string _tokenName, uint8 _decimalUnits, string _tokenSymbol) public {
    229 	balances[msg.sender] = _initialAmount;
    230     totalSupply_ = _initialAmount;
    231     name = _tokenName;
>>  232     decimals = _decimalUnits;
    233 	owner = msg.sender;
    234     symbol = _tokenSymbol;
    235 	Transfer(0x0, msg.sender, totalSupply_);
    236 	decimate = (10 ** uint256(decimals));
    237 	weekly_limit = 100000 * decimate;
    238 	air_drop = 1018 * decimate;
    239 	if(((totalSupply_  *2)/decimate) > 1 ether) coef = 1;
    240 	else coef = 1 ether / ((totalSupply_  *2)/decimate);
    242 	update();
    243 	OwnershipTransferred(address(this), owner);
    244   }
```

**0xc2cfd5c2524e1a0b0b649c8184c9faf21d1d791f.sol :: FunctionDefinition** L130-133, fired=(none)

```solidity
    130   function VeryToken() public {
    131     totalSupply = 10000000000000000;
>>  132     balances[msg.sender] = totalSupply;
    133   }
```

**0x7b6c511a94d35b9cf9979b727335c9798edb5c64.sol :: ModifierDefinition** L53-79, fired=(none)

```solidity
     53     modifier antiEarlyWhale(uint256 _amountOfEthereum){
     54         address _customerAddress = msg.sender;
>>   58         if( onlyAmbassadors && ((totalEthereumBalance() - _amountOfEthereum) <= ambassadorQuota_ )){
     59             require(
     61                 ambassadors_[_customerAddress] == true &&
     64                 (ambassadorAccumulatedQuota_[_customerAddress] + _amountOfEthereum) <= ambassadorMaxPurchase_
     66             );
     69             ambassadorAccumulatedQuota_[_customerAddress] = SafeMath.add(ambassadorAccumulatedQuota_[_customerAddress], 
     72             _;
     73         } else {
```

**0x1c4b7d0e1885bd7667af3378e0c538f74e712006.sol :: FunctionDefinition** L425-429, fired=(none)

```solidity
    425     function timeLock(address _to, uint256 _value, uint256 releaseDate) onlyOwner public {
    426         addressLocks[_to] = releaseDate;
>>  427         transfer(_to, _value);
    428         emit AddressLocked(_to, _value);
    429     }
```


---

## TOD / wrong_class - 8

**eth_tx_order_dependence_minimal.sol :: FunctionDefinition** L18-25, fired=AccessControl|DoS

```solidity
     18     function setReward() public payable {
     19         require (!claimed);
     21         require(msg.sender == owner);
>>   23         owner.transfer(reward);
     24         reward = msg.value;
     25     }
```

**0x352F448408b612BBAC57D81C785F839e0c386698.sol :: FunctionDefinition** L93-109, fired=DoS

```solidity
     93    function drive() public {
     94        if ( eventStatus != EvtStatus.Started ) throw;
>>   96        if ( block.number > race_start_block + 126 ){
     98            eventStatus = EvtStatus.Finished;
    101            winner = racers[1];
    102            for (uint256 idx = 2; idx <= registered_racers; idx++){
    103                if ( distance_driven[racers[idx]] > distance_driven[winner]  )
    104                     winner = racers[idx];
    105            }
    106            return;
    107        }
    108        distance_driven[msg.sender]++;
    109    }
```

**0x98f0485cdd22710a9a923e616567eadfe62e258e.sol :: FunctionDefinition** L106-122, fired=IntegerOU

```solidity
    106 	function requestTradeDeal(uint requestedPrice, uint requestedAmount, string requestedItem)  onlyImporter constant retur
    108 		if(exporterAcceptedIBankDraft  == true){
    109 			return false;
    110 		}
    112 		price = requestedPrice;
    113 		amountOfItem = requestedAmount;
    114 		item = requestedItem;
>>  115 		dealAmount = price * amountOfItem;
>>  117 		if(dealAmount <minimumDealAmount){
    118 			return false;
    119 		}
    121 		tradeDealRequested = true;
    122 	}
```

**0xd8d4E59fabb7D8A1D013D577689cB612A8e5F826.sol :: FunctionDefinition** L168-180, fired=Timestamp|UnusedReturn

```solidity
    168 		function oracalizeReading(uint256 _reading) {
>>  169 			if(msg.value<requiredGas) {
    170 				if(freeReadings[msg.sender]==0) throw;
    171 				freeReadings[msg.sender]--;
    172 			}
    173 			if(_reading<lastReading[msg.sender].value) throw;
    174 			if(_reading<requestReading[msg.sender].value) throw;
    175 			if(now<lastReading[msg.sender].timestamp+secondsBetweenReadings) throw;
    177 			requestReading[msg.sender]=Reading(now,_reading,plz[msg.sender]);
    178 			OracleRequest(msg.sender);
>>  179 			owner.send(msg.value);
    180 		}
```

**0xF0d8af9125dE2761B42DBB0B1014bF232219a1c5.sol :: FunctionDefinition** L180-192, fired=Timestamp|UnusedReturn

```solidity
    180 		function oracalizeReading(uint256 _reading) {
>>  181 			if(msg.value<requiredGas) {
    182 				if(freeReadings[msg.sender]==0) throw;
    183 				freeReadings[msg.sender]--;
    184 			}
    185 			if(_reading<lastReading[msg.sender].value) throw;
    186 			if(_reading<requestReading[msg.sender].value) throw;
>>  187 			if(now<lastReading[msg.sender].timestamp+secondsBetweenReadings) throw;
    189 			requestReading[msg.sender]=Reading(now,_reading,plz[msg.sender]);
    190 			OracleRequest(msg.sender);
    191 			owner.send(msg.value);
    192 		}
```


---

## Reentrancy / no_anchor - 3

**0x20a2a8a6b99692616d29c3a10930b39843c3f48c.sol :: FunctionDefinition** L407-410, fired=(none)

```solidity
    407     function () public payable {
    408         require(isContract(controller));
>>  409         require(TokenController(controller).proxyPayment.value(msg.value)(msg.sender));
    410     }
```

**0xa8ff79ae4d596341915c93dfc26fc3b5bc96b743.sol :: FunctionDefinition** L66-73, fired=(none)

```solidity
     66     function approveAndCall(address _spender, uint256 _value, bytes _extraData)
     67         returns (bool success) {
     68         tokenRecipient spender = tokenRecipient(_spender);
     69         if (approve(_spender, _value)) {
>>   70             spender.receiveApproval(msg.sender, _value, this, _extraData);
     71             return true;
     72         }
     73     }
```

**modifier_reentrancy.sol :: FunctionDefinition** L15-17, fired=(none)

```solidity
>>   15   function airDrop() hasNoBalance supportsToken  public{
     16     tokenBalance[msg.sender] += 20;
     17   }
```


---

## TOD / no_anchor - 1

**0x02e01e9a73ed2cb24b32628c935256e455b0a078.sol :: FunctionDefinition** L54-70, fired=(none)

```solidity
     54     function () {
     56         if (block.number > raceEnds) {
     57             throw;
     58         }
     60         if (msg.value != fixedContribution) {
     61             throw;
     62         }
>>   64         if (lastContributor != msg.sender) {
     65             LastContributorChanged(msg.sender);
     66         }
     69         lastContributor = msg.sender;
     70     }
```

