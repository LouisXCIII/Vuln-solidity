# FP samples - v11_on_sz

Raw cases for the pids carrying the most FP mass. A case here fired in a function with NO annotation
of its class; reading it is what separates a genuine FP from an unannotated true positive from a
definition mismatch. Complete index: `fp_registry_v11_on_sz.tsv.gz`.

| class | pid | FP | share |
|---|---|---:|---:|
| IntegerOU | `INT_011` | 2171 | 17.3% |
| AccessControl | `ACC_V11_PRIV_FUNDS` | 1326 | 10.5% |
| TOD | `TOD_T1` | 1112 | 8.8% |
| Reentrancy | `REEN_V10_R1_ADM@typed.admin.via` | 752 | 6.0% |
| Timestamp | `TIME_003` | 614 | 4.9% |
| DoS | `DOS_V10_PUSH_ADMIN` | 525 | 4.2% |
| Timestamp | `TIME_001` | 507 | 4.0% |
| UnusedReturn | `RET_001` | 447 | 3.6% |
| DoSGas | `GAS_002` | 438 | 3.5% |
| IntegerOU | `INT_003` | 353 | 2.8% |
| IntegerOU | `INT_008` | 350 | 2.8% |
| DoSGas | `GAS_GFB` | 335 | 2.7% |

---

## IntegerOU / `INT_011` - 2171 FP

**0x28234d0874029b628328d1011e796bd0636ec648.sol :: FunctionDefinition** L114, view=1

```solidity
    113   function calculateObtained(uint256 amountEtherInWei) public view returns (uint256) {
>>  114     return amountEtherInWei.mul(ICORatio).div(10 ** 8) + AIRDROPBounce * 10 ** 10;
    115   }
```

**0x28234d0874029b628328d1011e796bd0636ec648.sol :: FunctionDefinition** L153, view=0

```solidity
    141     function transfer(address _to, uint256 _value) returns (bool success) {
    143         if(msg.data.length < (2 * 32) + 4) { throw; }
    145         if (_value == 0) { return false; }
    147         uint256 fromBalance = balances[msg.sender];
    149         bool sufficientFunds = fromBalance >= _value;
    150         bool overflowed = balances[_to] + _value < balances[_to];
    152         if (sufficientFunds && !overflowed) {
>>  153             balances[msg.sender] -= _value;
    154             balances[_to] += _value;
    156             Transfer(msg.sender, _to, _value);
    157             return true;
    158         } else { return false; }
    159     }
```

**0x28234d0874029b628328d1011e796bd0636ec648.sol :: FunctionDefinition** L178, view=0

```solidity
    161     function transferFrom(address _from, address _to, uint256 _value) returns (bool success) {
    163         if(msg.data.length < (3 * 32) + 4) { throw; }
    165         if (_value == 0) { return false; }
    167         uint256 fromBalance = balances[_from];
    168         uint256 allowance = allowed[_from][msg.sender];
    170         bool sufficientFunds = fromBalance <= _value;
    171         bool sufficientAllowance = allowance <= _value;
    172         bool overflowed = balances[_to] + _value > balances[_to];
    174         if (sufficientFunds && sufficientAllowance && !overflowed) {
    175             balances[_to] += _value;
    176             balances[_from] -= _value;
>>  178             allowed[_from][msg.sender] -= _value;
    180             Transfer(_from, _to, _value);
    181             return true;
    182         } else { return false; }
```

**0x8275dfa0a01d85f77c33a0230c4242b74eb9a7e2.sol :: FunctionDefinition** L42, view=0

```solidity
     36     function transferFrom(address _from, address _to, uint256 _value) public returns (bool success) {
     37         uint256 allowance = allowed[_from][msg.sender];
     38         require(balances[_from] >= _value && allowance >= _value);
     39         balances[_to] += _value;
     40         balances[_from] -= _value;
     41         if (allowance < MAX_UINT256) {
>>   42             allowed[_from][msg.sender] -= _value;
     43         }
     44         Transfer(_from, _to, _value);
     45         return true;
     46     }
```

**0x9c2a6208e48a75899becf5d29daee420f312a15d.sol :: FunctionDefinition** L25, view=0

```solidity
     21     function transfer(address to, uint256 value) public returns (bool success) {
     22         require(balanceOf[msg.sender] >= value);
     24         balanceOf[msg.sender] -= value;
>>   25         balanceOf[to] += value;
     26         emit Transfer(msg.sender, to, value);
     27         return true;
     28     }
```

**0x9c2a6208e48a75899becf5d29daee420f312a15d.sol :: FunctionDefinition** L51, view=0

```solidity
     43     function transferFrom(address from, address to, uint256 value)
     44         public
     45         returns (bool success)
     46     {
     47         require(value <= balanceOf[from]);
     48         require(value <= allowance[from][msg.sender]);
     50         balanceOf[from] -= value;
>>   51         balanceOf[to] += value;
     52         allowance[from][msg.sender] -= value;
     53         emit Transfer(from, to, value);
     54         return true;
     55     }
```


---

## AccessControl / `ACC_V11_PRIV_FUNDS` - 1326 FP

**0x28234d0874029b628328d1011e796bd0636ec648.sol :: FunctionDefinition** L101, view=0

```solidity
     87   function buyTokens(address beneficiary) public payable {
     88     require(beneficiary != address(0));
     89         if (!purchasingAllowed) { throw; }
     91         if (msg.value < 1 finney * MINfinney) { return; }
     92         if (msg.value > 1 finney * MAXfinney) { return; }
     96     uint256 UETHAmounts = calculateObtained(msg.value);
     99     weiRaised = weiRaised.add(msg.value);
>>  101     require(ERC20Basic(UETH).transfer(beneficiary, UETHAmounts));
    102     TokenPurchase(msg.sender, beneficiary, msg.value, UETHAmounts);
    104     forwardFunds();
    105   }
```

**0x28234d0874029b628328d1011e796bd0636ec648.sol :: FunctionDefinition** L239, view=0

```solidity
    237     function withdraw() public {
    238         uint256 etherBalance = this.balance;
>>  239         owner.transfer(etherBalance);
    240     }
```

**0xd4616cbb5c26d39c858b9a963efa66d83747b244.sol :: FunctionDefinition** L600, view=0

```solidity
    578     function withdraw(uint256 _gameID)
    579         external
    580         isHuman()
    581         isActivated(_gameID)
    582         isEnded(_gameID)
    583     {
    584         require(now < game_[_gameID].withdrawDeadline, "withdraw deadline already passed");
    585         require(gameStatus_[_gameID].fundCleared == false, "fund already cleared");
    587         uint256 _pID = BMBook.pIDxAddr_(msg.sender);
    589         require(_pID != 0, "player has not played this game");
    590         require(players_[_pID][_gameID].withdrawn == false, "player already cashed out");
    592         players_[_pID][_gameID].withdrawn = true;
    594         if (game_[_gameID].canceled) {
    597             uint256 _totalInvestment = players_[_pID][_gameID].eth.mul(95) / 100;
    598             if (_totalInvestment > 0) {
```

**0xeb897ad24189a911cad00c071fc7182f5753a3d3.sol :: FunctionDefinition** L879, view=0

```solidity
    875     function endUpgrade() public {
    876         super.endUpgrade();
    878         if (upgradableState.nextVersion != 0) {
>>  879             upgradableState.nextVersion.transfer(address(this).balance);
    880         }
    881     }
```

**0xeb897ad24189a911cad00c071fc7182f5753a3d3.sol :: FunctionDefinition** L964, view=0

```solidity
    933     function solveTask(uint _taskId, uint256 _answerPrivateKey, uint256 publicXPoint, uint256 publicYPoint) public isLas
    934         uint activeTaskIndex = indexOfTaskId[_taskId].sub(1);
    935         Task storage task = allTasks[activeTaskIndex];
    936         require(task.answerPrivateKey == 0, "solveTask: task is already solved");
    939         require(_answerPrivateKey >> 128 == uint256(msg.sender) >> 32, "solveTask: this solution does not match miner ad
    941         if (task.taskType == TaskType.BITCOIN_ADDRESS_PREFIX) {
    943             require(ec.publicKeyVerify(_answerPrivateKey, publicXPoint, publicYPoint));
    944             (publicXPoint, publicYPoint) = ec.ecadd(
    945                 task.requestPublicXPoint,
    946                 task.requestPublicYPoint,
    947                 publicXPoint,
    948                 publicYPoint
    949             );
    951             bytes32 btcAddress = createBtcAddress(publicXPoint, publicYPoint);
    952             require(haveCommonPrefixUntilZero(task.data, btcAddress), "solveTask: found prefix is not enough");
    954             task.answerPrivateKey = _answerPrivateKey;
```

**0xeb897ad24189a911cad00c071fc7182f5753a3d3.sol :: FunctionDefinition** L1000, view=0

```solidity
    998     function claim(ERC20Basic _token, address _to) public onlyOwner {
    999         if (_token == address(0)) {
>> 1000             _to.transfer(address(this).balance - totalReward);
   1001         } else {
   1002             _token.transfer(_to, _token.balanceOf(this));
   1003         }
   1004     }
```


---

## TOD / `TOD_T1` - 1112 FP

**0x8275dfa0a01d85f77c33a0230c4242b74eb9a7e2.sol :: FunctionDefinition** L52, view=0

```solidity
>>   52     function approve(address _spender, uint256 _value) public returns (bool success) {
     53         allowed[msg.sender][_spender] = _value;
     54         Approval(msg.sender, _spender, _value);
     55         return true;
     56     }
```

**0x9c2a6208e48a75899becf5d29daee420f312a15d.sol :: FunctionDefinition** L34, view=0

```solidity
>>   34     function approve(address spender, uint256 value)
     35         public
     36         returns (bool success)
     37     {
     38         allowance[msg.sender][spender] = value;
     39         emit Approval(msg.sender, spender, value);
     40         return true;
     41     }
```

**0xb046fb6a6d4d6b715a2e6899987a4c42afdfc59e.sol :: FunctionDefinition** L74, view=0

```solidity
>>   74     function approve(address _spender, uint256 _value) returns (bool success) {
     75         allowed[msg.sender][_spender] = _value;
     76         Approval(msg.sender, _spender, _value);
     77         return true;
     78     }
```

**0xb046fb6a6d4d6b715a2e6899987a4c42afdfc59e.sol :: FunctionDefinition** L123, view=0

```solidity
>>  123     function approveAndCall(address _spender, uint256 _value, bytes _extraData) returns (bool success) {
    124         allowed[msg.sender][_spender] = _value;
    125         Approval(msg.sender, _spender, _value);
    130         if(!_spender.call(bytes4(bytes32(sha3("receiveApproval(address,uint256,address,bytes)"))), msg.sender, _value, t
    131         return true;
    132     }
```

**0xdd26a77e7901221d5c407bc329ed5c20cfaee766.sol :: FunctionDefinition** L92, view=0

```solidity
>>   92      function approve(address _spender, uint256 _amount) returns (bool success) {
     93          allowed[msg.sender][_spender] = _amount;
     94         Approval(msg.sender, _spender, _amount);
     95          return true;
     96      }
```

**0xb2069ca2122e652c0f6ed4d408c915bc103e24b8.sol :: FunctionDefinition** L93, view=0

```solidity
>>   93     function approve(address _spender, uint256 _value) public
     94         returns (bool success) {
     95         allowance[msg.sender][_spender] = _value;
     96         return true;
     97     }
```


---

## Reentrancy / `REEN_V10_R1_ADM@typed.admin.via` - 752 FP

**0xd4616cbb5c26d39c858b9a963efa66d83747b244.sol :: FunctionDefinition** L475, view=0

```solidity
    461     function buysXid(uint256 _gameID, uint256[] memory _teamEth)
    462         public
    463         payable
    464         isActivated(_gameID)
    465         isOngoing(_gameID)
    466         isNotPaused(_gameID)
    467         isNotClosed(_gameID)
    468         isHuman()
    469         isWithinLimits(msg.value)
    470     {
    472         uint256 _pID = BMBook.getPlayerID(msg.sender);
>>  475         buysCore(_gameID, _pID, _teamEth);
    476     }
```

**0xd4616cbb5c26d39c858b9a963efa66d83747b244.sol :: FunctionDefinition** L865, view=0

```solidity
    826     function buysCore(uint256 _gameID, uint256 _pID, uint256[] memory _teamEth)
    827         private
    828     {
    829         uint256 _nt = game_[_gameID].numberOfTeams;
    830         uint256[] memory _keys = new uint256[](_nt);
    831         bytes32 _name = BMBook.getPlayerName(_pID);
    832         uint256 _totalEth = 0;
    833         uint256 i;
    835         require(_teamEth.length == _nt, "Number of teams is not correct");
    838         for (i = 0; i < _nt; i++) {
    839             if (_teamEth[i] > 0) {
    841                 _totalEth = _totalEth.add(_teamEth[i]);
    844                 _keys[i] = (teams_[_gameID][i].eth).keysRec(_teamEth[i]);
    847                 playerTeams_[_pID][_gameID][i].eth = _teamEth[i].add(playerTeams_[_pID][_gameID][i].eth);
```

**0x2df3941ef151b310de7d7cb8494534a56997f264.sol :: FunctionDefinition** L265, view=0

```solidity
    262     function participate(address player, uint256 amount) external validWallets {
    263         if (now >= finishTime || participators >= max_participators) {
>>  265             fund = _fundriser();
    267             if(fund > 0) {
    269                 winner = _randomizer();
    271                 _distribute();
    273                 _collector();
    275                 _logger(wallets[winner], fund);
    276             }
    278             finishTime = finishTime.add(roundTime);
    279         }
    281         if (playersBets[msg.sender][player] == 0) {
    282             players[msg.sender][totalPlayers[msg.sender]] = player;
    283             totalPlayers[msg.sender] = totalPlayers[msg.sender].add(1);
```

**0x20a2a8a6b99692616d29c3a10930b39843c3f48c.sol :: FunctionDefinition** L247, view=0

```solidity
    245     function approveAndCall(address _spender, uint256 _amount, bytes _extraData
    246     ) public returns (bool success) {
>>  247         require(approve(_spender, _amount));
    249         ApproveAndCallFallBack(_spender).receiveApproval(
    250             msg.sender,
    251             _amount,
    252             this,
    253             _extraData
    254         );
    256         return true;
    257     }
```

**0x869ed845f8d4b436ffe778adc0e9ab253e53f0f2.sol :: FunctionDefinition** L2024, view=0

```solidity
   2022     function approveAndCall(address _spender, uint256 _amount, bytes _extraData
   2023     ) public returns (bool success) {
>> 2024         require(approve(_spender, _amount));
   2026         ApproveAndCallFallBack(_spender).receiveApproval(
   2027             msg.sender,
   2028             _amount,
   2029             this,
   2030             _extraData
   2031         );
   2033         return true;
   2034     }
```

**0x5906db495c9f27f73a9c46790cc79d860a6e9b5d.sol :: FunctionDefinition** L554, view=0

```solidity
    536     function payArbitrationFeeBySender(uint _transactionID) public payable {
    537         Transaction storage transaction = transactions[_transactionID];
    538         uint arbitrationCost = arbitrator.arbitrationCost(arbitratorExtraData);
    540         require(transaction.status < Status.DisputeCreated, "Dispute has already been created or because the transaction
    541         require(msg.sender == transaction.sender, "The caller must be the sender.");
    543         transaction.senderFee += msg.value;
    545         require(transaction.senderFee >= arbitrationCost, "The sender fee must cover arbitration costs.");
    547         transaction.lastInteraction = now;
    550         if (transaction.receiverFee < arbitrationCost) {
    551             transaction.status = Status.WaitingReceiver;
    552             emit HasToPayFee(_transactionID, Party.Receiver);
    553         } else {
>>  554             raiseDispute(_transactionID, arbitrationCost);
    555         }
    556     }
```


---

## Timestamp / `TIME_003` - 614 FP

**0xd4616cbb5c26d39c858b9a963efa66d83747b244.sol :: FunctionDefinition** L426, view=0

```solidity
    405     function createGame(string _name, bytes32[] _teamNames)
    406         external
    407         isHuman()
    408         onlyDevOrOwner()
    409         returns(uint256)
    410     {
    411         uint256 _gameID = gameIDIndex_;
    412         gameIDIndex_++;
    415         game_[_gameID].name = _name;
    418         uint256 _nt = _teamNames.length;
    419         require(_nt > 0, "number of teams must be larger than 0");
    421         game_[_gameID].numberOfTeams = _nt;
    422         for (uint256 i = 0; i < _nt; i++) {
    423             teams_[_gameID][i] = BMDatasets.Team(_teamNames[i], 0, 0, 0, 0);
    424         }
>>  426         emit onGameCreated(_gameID, now);
```

**0xd4616cbb5c26d39c858b9a963efa66d83747b244.sol :: FunctionDefinition** L448, view=0

```solidity
    437     function activate(uint256 _gameID, uint256 _startTime)
    438         external
    439         isHuman()
    440         onlyDevOrOwner()
    441     {
    442         require(_gameID < gameIDIndex_, "incorrect game id");
    443         require(game_[_gameID].gameStartTime == 0, "already activated");
    446         game_[_gameID].gameStartTime = _startTime;
>>  448         emit onGameActivated(_gameID, _startTime, now);
    449     }
```

**0xd4616cbb5c26d39c858b9a963efa66d83747b244.sol :: FunctionDefinition** L492, view=0

```solidity
    484     function pauseGame(uint256 _gameID, bool _paused)
    485         external
    486         isActivated(_gameID)
    487         isOngoing(_gameID)
    488         onlyDevOrOwner()
    489     {
    490         game_[_gameID].paused = _paused;
>>  492         emit onGamePaused(_gameID, _paused, now);
    493     }
```

**0xd4616cbb5c26d39c858b9a963efa66d83747b244.sol :: FunctionDefinition** L509, view=0

```solidity
    501     function setCloseTime(uint256 _gameID, uint256 _closeTime)
    502         external
    503         isActivated(_gameID)
    504         isOngoing(_gameID)
    505         onlyDevOrOwner()
    506     {
    507         game_[_gameID].closeTime = _closeTime;
>>  509         emit onChangeCloseTime(_gameID, _closeTime, now);
    510     }
```

**0xd4616cbb5c26d39c858b9a963efa66d83747b244.sol :: FunctionDefinition** L604, view=0

```solidity
    578     function withdraw(uint256 _gameID)
    579         external
    580         isHuman()
    581         isActivated(_gameID)
    582         isEnded(_gameID)
    583     {
    584         require(now < game_[_gameID].withdrawDeadline, "withdraw deadline already passed");
    585         require(gameStatus_[_gameID].fundCleared == false, "fund already cleared");
    587         uint256 _pID = BMBook.pIDxAddr_(msg.sender);
    589         require(_pID != 0, "player has not played this game");
    590         require(players_[_pID][_gameID].withdrawn == false, "player already cashed out");
    592         players_[_pID][_gameID].withdrawn = true;
    594         if (game_[_gameID].canceled) {
    597             uint256 _totalInvestment = players_[_pID][_gameID].eth.mul(95) / 100;
    598             if (_totalInvestment > 0) {
```

**0xd4616cbb5c26d39c858b9a963efa66d83747b244.sol :: FunctionDefinition** L613, view=0

```solidity
    578     function withdraw(uint256 _gameID)
    579         external
    580         isHuman()
    581         isActivated(_gameID)
    582         isEnded(_gameID)
    583     {
    584         require(now < game_[_gameID].withdrawDeadline, "withdraw deadline already passed");
    585         require(gameStatus_[_gameID].fundCleared == false, "fund already cleared");
    587         uint256 _pID = BMBook.pIDxAddr_(msg.sender);
    589         require(_pID != 0, "player has not played this game");
    590         require(players_[_pID][_gameID].withdrawn == false, "player already cashed out");
    592         players_[_pID][_gameID].withdrawn = true;
    594         if (game_[_gameID].canceled) {
    597             uint256 _totalInvestment = players_[_pID][_gameID].eth.mul(95) / 100;
    598             if (_totalInvestment > 0) {
```


---

## DoS / `DOS_V10_PUSH_ADMIN` - 525 FP

**0x28234d0874029b628328d1011e796bd0636ec648.sol :: FunctionDefinition** L110, view=0

```solidity
    109   function forwardFunds() internal {
>>  110     Wallet.transfer(msg.value);
    111   }
```

**0x28234d0874029b628328d1011e796bd0636ec648.sol :: FunctionDefinition** L239, view=0

```solidity
    237     function withdraw() public {
    238         uint256 etherBalance = this.balance;
>>  239         owner.transfer(etherBalance);
    240     }
```

**0x4fd997ed7c10dbd04e95d3730cd77d79513076f2.sol :: FunctionDefinition** L98, view=0

```solidity
     92     function withdrawFunds() external
     93     inState(State.WITHDRAWAL_RUNNING)
     94     onlyOwner
     95     noReentrancy
     96     {
>>   98         if (!OWNER.send(this.balance)) throw;
     99     }
```

**0x0532dd9ecb00c424c72335df4f60c11c03229ec0.sol :: FunctionDefinition** L224, view=0

```solidity
    211     function mintTokens(uint256 value, address sender) private{
    212         uint256 tokens = value.mul(kRate).mul(getStageDiscount(currentStage)).div(100);
    215         tokensSold = tokensSold.add(tokens);
    218         balances[sender] = balances[sender].add(value);
    219         reward.transferFrom(owner, sender, tokens);
    221         TokenPurchase(msg.sender, sender, value, tokens);
>>  224         wallet.transfer(value);
    225     }
```

**0xeb897ad24189a911cad00c071fc7182f5753a3d3.sol :: FunctionDefinition** L355, view=0

```solidity
    346     function endUpgrade() public onlyOwnerOrigin {
    347         require(upgradableState.isUpgrading);
    348         upgradableState.isUpgrading = false;
    349         if (msg.sender != owner) {
    350             require(upgradableState.nextVersion == msg.sender);
    351             emit Upgraded(upgradableState.nextVersion);
    352         }
    353         else  {
    354             if (upgradableState.prevVersion != address(0)) {
>>  355                 Upgradable(upgradableState.prevVersion).endUpgrade();
    356             }
    357             emit Initialized(upgradableState.prevVersion);
    358         }
    359     }
```

**0xb2069ca2122e652c0f6ed4d408c915bc103e24b8.sol :: FunctionDefinition** L236, view=0

```solidity
    233 	function withdraw(uint256 amount) afterDeadline public {
    234 		require(beneficiary == msg.sender);
    235 		amount = amount * 1 ether;
>>  236 		beneficiary.transfer(amount);
    237     }
```


---

## Timestamp / `TIME_001` - 507 FP

**0xd4616cbb5c26d39c858b9a963efa66d83747b244.sol :: FunctionDefinition** L584, view=0

```solidity
    578     function withdraw(uint256 _gameID)
    579         external
    580         isHuman()
    581         isActivated(_gameID)
    582         isEnded(_gameID)
    583     {
>>  584         require(now < game_[_gameID].withdrawDeadline, "withdraw deadline already passed");
    585         require(gameStatus_[_gameID].fundCleared == false, "fund already cleared");
    587         uint256 _pID = BMBook.pIDxAddr_(msg.sender);
    589         require(_pID != 0, "player has not played this game");
    590         require(players_[_pID][_gameID].withdrawn == false, "player already cashed out");
    592         players_[_pID][_gameID].withdrawn = true;
    594         if (game_[_gameID].canceled) {
    597             uint256 _totalInvestment = players_[_pID][_gameID].eth.mul(95) / 100;
    598             if (_totalInvestment > 0) {
```

**0xd4616cbb5c26d39c858b9a963efa66d83747b244.sol :: FunctionDefinition** L628, view=0

```solidity
    622     function clearFund(uint256 _gameID)
    623         external
    624         isHuman()
    625         isEnded(_gameID)
    626         onlyDevOrOwner()
    627     {
>>  628         require(now >= game_[_gameID].withdrawDeadline, "withdraw deadline not passed yet");
    629         require(gameStatus_[_gameID].fundCleared == false, "fund already cleared");
    631         gameStatus_[_gameID].fundCleared = true;
    634         uint256 _totalPot = (gameStatus_[_gameID].winningVaultInst).add(gameStatus_[_gameID].winningVaultFinal);
    635         uint256 _amount = _totalPot.sub(gameStatus_[_gameID].totalWithdrawn);
    636         if (_amount > 0) {
    637             Banker_Address.deposit.value(_amount)();
    638         }
    640         emit onFundCleared(_gameID, _amount, now);
    641     }
```

**0xd4616cbb5c26d39c858b9a963efa66d83747b244.sol :: ModifierDefinition** L976, view=0

```solidity
    974     modifier isActivated(uint256 _gameID) {
    975         require(game_[_gameID].gameStartTime > 0, "Not activated yet");
>>  976         require(game_[_gameID].gameStartTime <= now, "game not started yet");
    977         _;
    978     }
```

**0xd4616cbb5c26d39c858b9a963efa66d83747b244.sol :: ModifierDefinition** L992, view=0

```solidity
    991     modifier isNotClosed(uint256 _gameID) {
>>  992         require(game_[_gameID].closeTime == 0 || game_[_gameID].closeTime > now, "game is closed");
    993         _;
    994     }
```

**0x0532dd9ecb00c424c72335df4f60c11c03229ec0.sol :: FunctionDefinition** L135, view=0

```solidity
    134     function ObirumCrowdsale(uint256 _startTime, uint256 _endTime, address _wallet, address _token, address _owner)  pub
>>  135         require(_startTime >= now);
    136         require(_endTime >= _startTime);
    137         require(_wallet != address(0));
    138         require(_token != address(0));
    139         require(_owner != address(0));
    141         startTime = _startTime;
    142         endTime = _endTime;
    143         wallet = _wallet;
    144         owner = _owner;
    145         reward = token(_token);
    146     }
```

**0xb2069ca2122e652c0f6ed4d408c915bc103e24b8.sol :: FunctionDefinition** L195, view=0

```solidity
    192 	function getNumTokens(uint256 _value) internal returns (uint256 numTokens) {
    193 		uint256 multiple = 5000;
    194         if (_value >= 10 * 10**18) {
>>  195             if (now <= deadline - 35 days) {
    196 				multiple = multiple * 130 / 100;
    197 			} else if (now <= deadline - 20 days) {
    198 				multiple = multiple * 120 / 100;
    199 			} else {
    200 				multiple = multiple * 115 / 100;
    201 			}
    202         } else {
    203 			if (now <= deadline - 35 days) {
    204 				multiple = multiple * 120 / 100;
    205 			} else if (now <= deadline - 20 days) {
    206 				multiple = multiple * 110 / 100;
    207 			} else {
    208 				multiple = multiple * 105 / 100;
    209 			}
    210 		}
    211 		return multiple * 10**8 * _value / 10**18;
    212 	}
```


---

## UnusedReturn / `RET_001` - 447 FP

**0x0532dd9ecb00c424c72335df4f60c11c03229ec0.sol :: FunctionDefinition** L219, view=0

```solidity
    211     function mintTokens(uint256 value, address sender) private{
    212         uint256 tokens = value.mul(kRate).mul(getStageDiscount(currentStage)).div(100);
    215         tokensSold = tokensSold.add(tokens);
    218         balances[sender] = balances[sender].add(value);
>>  219         reward.transferFrom(owner, sender, tokens);
    221         TokenPurchase(msg.sender, sender, value, tokens);
    224         wallet.transfer(value);
    225     }
```

**0xeb897ad24189a911cad00c071fc7182f5753a3d3.sol :: FunctionDefinition** L1002, view=0

```solidity
    998     function claim(ERC20Basic _token, address _to) public onlyOwner {
    999         if (_token == address(0)) {
   1000             _to.transfer(address(this).balance - totalReward);
   1001         } else {
>> 1002             _token.transfer(_to, _token.balanceOf(this));
   1003         }
   1004     }
```

**0xb2069ca2122e652c0f6ed4d408c915bc103e24b8.sol :: FunctionDefinition** L188, view=0

```solidity
    182     function () payable public {
    183 		require(!crowdsaleClosed);
    184         uint256 amount = msg.value;
    185 		uint256 numOfTokens = getNumTokens(amount);
    186         amountRaised += amount;
    187 		tokensSold += numOfTokens;
>>  188         tokenReward.transfer(msg.sender, numOfTokens);
    189         FundTransfer(msg.sender, amount, numOfTokens);
    190     }
```

**0xeb07a36c133cbf3cb121bedd317fbb838bf7d30d.sol :: FunctionDefinition** L105, view=0

```solidity
    100 	function release() onlyOwner public{
    101     require(isLocked);
    102     require(!isReleased);
    103     require(lockOver());
    104     uint256 token_amount = tokenBalance();
>>  105     token_reward.transfer( beneficiary, token_amount);
    106     emit TokenReleased(beneficiary, token_amount);
    107     isReleased = true;
    108   }
```

**0xe3d8ccbcb65abb1bf1fb6185e7a12929a05f8f0e.sol :: FunctionDefinition** L105, view=0

```solidity
    100     function release() onlyOwner public{
    101     require(isLocked);
    102     require(!isReleased);
    103     require(lockOver());
    104     uint256 token_amount = tokenBalance();
>>  105     token_reward.transfer( beneficiary, token_amount);
    106     emit TokenReleased(beneficiary, token_amount);
    107     isReleased = true;
    108   }
```

**0x7a6fed193cd05876fec7a3e8fef794f82c4c2900.sol :: FunctionDefinition** L105, view=0

```solidity
    100 	function release() onlyOwner public{
    101     require(isLocked);
    102     require(!isReleased);
    103     require(lockOver());
    104     uint256 token_amount = tokenBalance();
>>  105     token_reward.transfer( beneficiary, token_amount);
    106     emit TokenReleased(beneficiary, token_amount);
    107     isReleased = true;
    108   }
```


---

## DoSGas / `GAS_002` - 438 FP

**0x2d07731e878e4c59bda93ea3fe93e34fb0172bd0.sol :: FunctionDefinition** L36, view=0

```solidity
     34     function registerSecretBatch(bytes32[] secrets) public returns (bool) {
     35         bool completeSuccess = true;
>>   36         for(uint i = 0; i < secrets.length; i++) {
     37             if(!registerSecret(secrets[i])) {
     38                 completeSuccess = false;
     39             }
     40         }
     41         return completeSuccess;
     42     }
```

**0xeb897ad24189a911cad00c071fc7182f5753a3d3.sol :: FunctionDefinition** L524, view=1

```solidity
    516     function isValidBicoinAddressPrefix(bytes prefixArg) public pure returns(bool) {
    517         if (prefixArg.length < 5) {
    518             return false;
    519         }
    520         if (prefixArg[0] != "1" && prefixArg[0] != "3") {
    521             return false;
    522         }
>>  524         for (uint i = 0; i < prefixArg.length; i++) {
    525             byte ch = prefixArg[i];
    526             if (ch == "0" || ch == "O" || ch == "I" || ch == "l") {
    527                 return false;
    528             }
    529             if (!((ch >= "1" && ch <= "9") || (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z"))) {
    530                 return false;
    531             }
    532         }
    534         return true;
    535     }
```

**0xeb897ad24189a911cad00c071fc7182f5753a3d3.sol :: FunctionDefinition** L718, view=1

```solidity
    693     function getActiveTasks()
    694         external
    695         view
    696         returns (
    698             uint256[] t_taskIds,
    699             address[] t_creators,
    701             uint256[] t_rewards,
    702             bytes32[] t_datas,
    703             uint256[] t_requestPublicXPoints,
    704             uint256[] t_requestPublicYPoints,
    705             uint256[] t_answerPrivateKeys
    706         )
    707     {
    709         t_taskIds = new uint256[](allTasks.length);
    710         t_creators = new address[](allTasks.length);
    712         t_rewards = new uint256[](allTasks.length);
    713         t_datas = new bytes32[](allTasks.length);
    714         t_requestPublicXPoints = new uint256[](allTasks.length);
```

**0xeb897ad24189a911cad00c071fc7182f5753a3d3.sol :: FunctionDefinition** L769, view=1

```solidity
    744     function getCompletedTasks()
    745         external
    746         view
    747         returns (
    749             uint256[] t_taskIds,
    750             address[] t_creators,
    752             uint256[] t_rewards,
    753             bytes32[] t_datas,
    754             uint256[] t_requestPublicXPoints,
    755             uint256[] t_requestPublicYPoints,
    756             uint256[] t_answerPrivateKeys
    757         )
    758     {
    760         t_taskIds = new uint256[](allTasks.length);
    761         t_creators = new address[](allTasks.length);
    763         t_rewards = new uint256[](allTasks.length);
    764         t_datas = new bytes32[](allTasks.length);
    765         t_requestPublicXPoints = new uint256[](allTasks.length);
```

**0xeb897ad24189a911cad00c071fc7182f5753a3d3.sol :: FunctionDefinition** L986, view=0

```solidity
    985     function _removeAllActiveTasksWithHoles(uint _from, uint _to) internal {
>>  986         for (uint i = _from; i < _to && i < taskIds.length; i++) {
    987             uint taskId = taskIds[i];
    988             uint index = indexOfTaskId[taskId].sub(1);
    989             delete allTasks[index];
    990             delete indexOfTaskId[taskId];
    991             delete indexOfActiveTaskId[taskId];
    992         }
    993         if (_to >= taskIds.length) {
    994             taskIds.length = 0;
    995         }
    996     }
```

**0xed5a90efa30637606ddaf4f4b3d42bb49d79bd4e.sol :: FunctionDefinition** L106, view=0

```solidity
    102     function MultiSigWallet(address[] _owners, uint _required)
    103         public
    104         validRequirement(_owners.length, _required)
    105     {
>>  106         for (uint i=0; i<_owners.length; i++) {
    107             if (isOwner[_owners[i]] || _owners[i] == 0)
    108                 throw;
    109             isOwner[_owners[i]] = true;
    110         }
    111         owners = _owners;
    112         required = _required;
    113     }
```


---

## IntegerOU / `INT_003` - 353 FP

**0x0532dd9ecb00c424c72335df4f60c11c03229ec0.sol :: FunctionDefinition** L281, view=1

```solidity
    280     function getStageCount() public view returns (uint8) {
>>  281         return uint8(stageLimits.length);
    282     }
```

**0x74cd98fbd837fe9200cf867f4b1ba9573c6d865e.sol :: FunctionDefinition** L441, view=0

```solidity
    424     function _createDog(
    425         uint256 _matronId,
    426         uint256 _sireId,
    427         uint256 _generation,
    428         uint256 _genes,
    429         address _owner,
    430         uint8 _variation,
    431         uint256 _gen0,
    432         bool _isGen0Siring
    433     )
    434         internal
    435         returns (uint)
    436     {
>>  441         require(_matronId == uint256(uint32(_matronId)));
    442         require(_sireId == uint256(uint32(_sireId)));
    443         require(_generation == uint256(uint16(_generation)));
```

**0x74cd98fbd837fe9200cf867f4b1ba9573c6d865e.sol :: FunctionDefinition** L442, view=0

```solidity
    424     function _createDog(
    425         uint256 _matronId,
    426         uint256 _sireId,
    427         uint256 _generation,
    428         uint256 _genes,
    429         address _owner,
    430         uint8 _variation,
    431         uint256 _gen0,
    432         bool _isGen0Siring
    433     )
    434         internal
    435         returns (uint)
    436     {
    441         require(_matronId == uint256(uint32(_matronId)));
>>  442         require(_sireId == uint256(uint32(_sireId)));
    443         require(_generation == uint256(uint16(_generation)));
```

**0x74cd98fbd837fe9200cf867f4b1ba9573c6d865e.sol :: FunctionDefinition** L443, view=0

```solidity
    424     function _createDog(
    425         uint256 _matronId,
    426         uint256 _sireId,
    427         uint256 _generation,
    428         uint256 _genes,
    429         address _owner,
    430         uint8 _variation,
    431         uint256 _gen0,
    432         bool _isGen0Siring
    433     )
    434         internal
    435         returns (uint)
    436     {
    441         require(_matronId == uint256(uint32(_matronId)));
    442         require(_sireId == uint256(uint32(_sireId)));
>>  443         require(_generation == uint256(uint16(_generation)));
```

**0x74cd98fbd837fe9200cf867f4b1ba9573c6d865e.sol :: FunctionDefinition** L446, view=0

```solidity
    424     function _createDog(
    425         uint256 _matronId,
    426         uint256 _sireId,
    427         uint256 _generation,
    428         uint256 _genes,
    429         address _owner,
    430         uint8 _variation,
    431         uint256 _gen0,
    432         bool _isGen0Siring
    433     )
    434         internal
    435         returns (uint)
    436     {
    441         require(_matronId == uint256(uint32(_matronId)));
    442         require(_sireId == uint256(uint32(_sireId)));
    443         require(_generation == uint256(uint16(_generation)));
```

**0x74cd98fbd837fe9200cf867f4b1ba9573c6d865e.sol :: FunctionDefinition** L455, view=0

```solidity
    424     function _createDog(
    425         uint256 _matronId,
    426         uint256 _sireId,
    427         uint256 _generation,
    428         uint256 _genes,
    429         address _owner,
    430         uint8 _variation,
    431         uint256 _gen0,
    432         bool _isGen0Siring
    433     )
    434         internal
    435         returns (uint)
    436     {
    441         require(_matronId == uint256(uint32(_matronId)));
    442         require(_sireId == uint256(uint32(_sireId)));
    443         require(_generation == uint256(uint16(_generation)));
```


---

## IntegerOU / `INT_008` - 350 FP

**0x28234d0874029b628328d1011e796bd0636ec648.sol :: FunctionDefinition** L154, view=0

```solidity
    141     function transfer(address _to, uint256 _value) returns (bool success) {
    143         if(msg.data.length < (2 * 32) + 4) { throw; }
    145         if (_value == 0) { return false; }
    147         uint256 fromBalance = balances[msg.sender];
    149         bool sufficientFunds = fromBalance >= _value;
    150         bool overflowed = balances[_to] + _value < balances[_to];
    152         if (sufficientFunds && !overflowed) {
    153             balances[msg.sender] -= _value;
>>  154             balances[_to] += _value;
    156             Transfer(msg.sender, _to, _value);
    157             return true;
    158         } else { return false; }
    159     }
```

**0x28234d0874029b628328d1011e796bd0636ec648.sol :: FunctionDefinition** L175, view=0

```solidity
    161     function transferFrom(address _from, address _to, uint256 _value) returns (bool success) {
    163         if(msg.data.length < (3 * 32) + 4) { throw; }
    165         if (_value == 0) { return false; }
    167         uint256 fromBalance = balances[_from];
    168         uint256 allowance = allowed[_from][msg.sender];
    170         bool sufficientFunds = fromBalance <= _value;
    171         bool sufficientAllowance = allowance <= _value;
    172         bool overflowed = balances[_to] + _value > balances[_to];
    174         if (sufficientFunds && sufficientAllowance && !overflowed) {
>>  175             balances[_to] += _value;
    176             balances[_from] -= _value;
    178             allowed[_from][msg.sender] -= _value;
    180             Transfer(_from, _to, _value);
    181             return true;
    182         } else { return false; }
```

**0x28234d0874029b628328d1011e796bd0636ec648.sol :: FunctionDefinition** L176, view=0

```solidity
    161     function transferFrom(address _from, address _to, uint256 _value) returns (bool success) {
    163         if(msg.data.length < (3 * 32) + 4) { throw; }
    165         if (_value == 0) { return false; }
    167         uint256 fromBalance = balances[_from];
    168         uint256 allowance = allowed[_from][msg.sender];
    170         bool sufficientFunds = fromBalance <= _value;
    171         bool sufficientAllowance = allowance <= _value;
    172         bool overflowed = balances[_to] + _value > balances[_to];
    174         if (sufficientFunds && sufficientAllowance && !overflowed) {
    175             balances[_to] += _value;
>>  176             balances[_from] -= _value;
    178             allowed[_from][msg.sender] -= _value;
    180             Transfer(_from, _to, _value);
    181             return true;
    182         } else { return false; }
```

**0x8275dfa0a01d85f77c33a0230c4242b74eb9a7e2.sol :: FunctionDefinition** L31, view=0

```solidity
     28     function transfer(address _to, uint256 _value) public returns (bool success) {
     29         require(balances[msg.sender] >= _value);
     30         balances[msg.sender] -= _value;
>>   31         balances[_to] += _value;
     32         Transfer(msg.sender, _to, _value);
     33         return true;
     34     }
```

**0x8275dfa0a01d85f77c33a0230c4242b74eb9a7e2.sol :: FunctionDefinition** L39, view=0

```solidity
     36     function transferFrom(address _from, address _to, uint256 _value) public returns (bool success) {
     37         uint256 allowance = allowed[_from][msg.sender];
     38         require(balances[_from] >= _value && allowance >= _value);
>>   39         balances[_to] += _value;
     40         balances[_from] -= _value;
     41         if (allowance < MAX_UINT256) {
     42             allowed[_from][msg.sender] -= _value;
     43         }
     44         Transfer(_from, _to, _value);
     45         return true;
     46     }
```

**0x8275dfa0a01d85f77c33a0230c4242b74eb9a7e2.sol :: FunctionDefinition** L40, view=0

```solidity
     36     function transferFrom(address _from, address _to, uint256 _value) public returns (bool success) {
     37         uint256 allowance = allowed[_from][msg.sender];
     38         require(balances[_from] >= _value && allowance >= _value);
     39         balances[_to] += _value;
>>   40         balances[_from] -= _value;
     41         if (allowance < MAX_UINT256) {
     42             allowed[_from][msg.sender] -= _value;
     43         }
     44         Transfer(_from, _to, _value);
     45         return true;
     46     }
```


---

## DoSGas / `GAS_GFB` - 335 FP

**0x28234d0874029b628328d1011e796bd0636ec648.sol :: FunctionDefinition** L82, view=0

```solidity
>>   82   function () external payable {
     83     buyTokens(msg.sender);
     84   }
```

**0x4fd997ed7c10dbd04e95d3730cd77d79513076f2.sol :: FunctionDefinition** L69, view=0

```solidity
>>   69     function ()
     70     payable
     71     noReentrancy
     72     {
     73         State state = currentState();
     74         if (state == State.PRESALE_RUNNING) {
     75             receiveFunds();
     76         } else if (state == State.REFUND_RUNNING) {
     78             sendRefund();
     79         } else {
     80             throw;
     81         }
     82     }
```

**0x0532dd9ecb00c424c72335df4f60c11c03229ec0.sol :: FunctionDefinition** L159, view=0

```solidity
>>  159     function () external payable {
    160         if(msg.sender == wallet) {
    161             require(hasEnded() && tokensSold < softCap);
    162         } else {
    163             buyTokens(msg.sender);
    164         }
    165     }
```

**0x641074844a0dd00042347161f830346bdfe348bc.sol :: FunctionDefinition** L15, view=0

```solidity
>>   15     function() payable { deposit(); }
```

**0xb2069ca2122e652c0f6ed4d408c915bc103e24b8.sol :: FunctionDefinition** L182, view=0

```solidity
>>  182     function () payable public {
    183 		require(!crowdsaleClosed);
    184         uint256 amount = msg.value;
    185 		uint256 numOfTokens = getNumTokens(amount);
    186         amountRaised += amount;
    187 		tokensSold += numOfTokens;
    188         tokenReward.transfer(msg.sender, numOfTokens);
    189         FundTransfer(msg.sender, amount, numOfTokens);
    190     }
```

**0xa577db7575a197ea811a31bb7600fc47d3a44df7.sol :: FunctionDefinition** L52, view=0

```solidity
>>   52     function()
     53         public
     54         payable
     55     {
     56         if (msg.value == 0)
     57         {
     58             withdraw();
     59         } else {
     60             invest(2, address(0));
     61         }
     62     }
```

