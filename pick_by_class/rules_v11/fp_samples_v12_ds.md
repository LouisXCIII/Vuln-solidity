# FP samples - v12_ds

Raw cases for the pids carrying the most FP mass. A case here fired in a function with NO annotation
of its class; reading it is what separates a genuine FP from an unannotated true positive from a
definition mismatch. Complete index: `fp_registry_v12_ds.tsv.gz`.

| class | pid | FP | share |
|---|---|---:|---:|
| IntegerOU | `SEM_INT` | 1446 | 12.4% |
| CallToUnknown | `CTU_002` | 1205 | 10.3% |
| AccessControl | `ACC_V11_PRIV_FUNDS` | 805 | 6.9% |
| Timestamp | `TIME_003` | 764 | 6.6% |
| DoS | `DOS_V10_PUSH_OTHER` | 587 | 5.0% |
| UnusedReturn | `RET_V12_NAMED` | 582 | 5.0% |
| UnusedReturn | `RET_002` | 522 | 4.5% |
| DoSGas | `GAS_002` | 521 | 4.5% |
| Timestamp | `TIME_001` | 482 | 4.1% |
| IntegerOU | `INT_011` | 459 | 3.9% |
| DoS | `DOS_V10_PUSH_ADMIN` | 424 | 3.6% |
| UnusedReturn | `RET_001` | 389 | 3.3% |

---

## IntegerOU / `SEM_INT` - 1446 FP

**Relayer.sol :: _getPrices** L107, view=1

```solidity
>>  107     function _getPrices(uint16 _dstChainId, uint16 _outboundProofType, address, bytes memory _adapterParameters) interna
    109         require(_adapterParameters.length == 34 || _adapterParameters.length > 66, "Relayer: wrong _adapterParameters si
    110         uint16 txType;
    111         uint extraGas;
    112         assembly {
    113             txType := mload(add(_adapterParameters, 2))
    114             extraGas := mload(add(_adapterParameters, 34))
    115         }
    116         require(extraGas > 0, "Relayer: gas too low");
    117         require(txType == 1 || txType == 2, "Relayer: unsupported txType");
    119         DstPrice storage dstPrice = dstPriceLookup[_dstChainId];
    120         DstConfig storage dstConfig = dstConfigLookup[_dstChainId][_outboundProofType];
    122         uint totalRemoteToken;
    123         if (txType == 2) {
    124             uint dstNativeAmt;
    125             assembly {
    126                 dstNativeAmt := mload(add(_adapterParameters, 66))
    127             }
    128             require(dstConfig.dstNativeAmtCap >= dstNativeAmt, "Relayer: dstNativeAmt too large");
```

**Zunami.sol :: calcManagementFee** L74, view=1

```solidity
>>   74     function calcManagementFee(uint256 amount) public view virtual
     75     returns (uint256)
     76     {
     77         return (amount * managementFee) / FEE_DENOMINATOR;
     78     }
```

**Zunami.sol :: lpPrice** L90, view=1

```solidity
>>   90     function lpPrice() public view virtual returns (uint256) {
     91         return totalHoldings() * 1e18 / totalSupply();
     92     }
```

**Zunami.sol :: completeDeposits** L120, view=0

```solidity
>>  120     function completeDeposits(address[] memory userList, uint256 pid)
    121     external virtual onlyOwner
    122     {
    123         IStrategy strategy = poolInfo[pid].strategy;
    124         uint256[3] memory totalAmounts;
    126         uint256 addHoldings = 0;
    127         uint256 holdings = totalHoldings();
    128         for (uint256 i = 0; i < userList.length; i++) {
    129             userCompleteHoldings.push(0);
    130             for (uint256 x = 0; x < totalAmounts.length; ++x) {
    131                 uint256 decimalsMultiplier = 1;
    132                 if (IERC20Metadata(tokens[x]).decimals() < 18) {
    133                     decimalsMultiplier =
    134                     10 ** (18 - IERC20Metadata(tokens[x]).decimals());
    135                 }
    136                 totalAmounts[x] += accDepositPending[userList[i]][x];
    137                 addHoldings += accDepositPending[userList[i]][x] * decimalsMultiplier;
    138                 userCompleteHoldings[i] += accDepositPending[userList[i]][x] * decimalsMultiplier;
    139             }
    140         }
    141         for (uint256 _i = 0; _i < POOL_ASSETS; ++_i) {
```

**Zunami.sol :: completeWithdrawals** L169, view=0

```solidity
>>  169     function completeWithdrawals(uint256 withdrawalsToComplete, uint256 pid)
    170     external virtual onlyOwner
    171     {
    172         uint256 maxWithdrawals = withdrawalsToComplete < pendingWithdrawals.length
    173         ? withdrawalsToComplete : pendingWithdrawals.length;
    174         for (uint256 i = 0; i < maxWithdrawals && pendingWithdrawals.length > 0; i++) {
    175             delegatedWithdrawal(
    176                 pendingWithdrawals[0].withdrawer,
    177                 pendingWithdrawals[0].lpAmount,
    178                 pendingWithdrawals[0].minAmounts,
    179                 pid
    180             );
    181             pendingWithdrawals[0] = pendingWithdrawals[pendingWithdrawals.length - 1];
    182             pendingWithdrawals.pop();
    183         }
    184     }
```

**Zunami.sol :: deposit** L186, view=0

```solidity
>>  186     function deposit(uint256[3] memory amounts, uint256 pid)
    187     external virtual isLocked returns (uint256)
    188     {
    189         IStrategy strategy = poolInfo[pid].strategy;
    190         require(block.timestamp >= poolInfo[pid].startTime, "Zunami: strategy not started yet!");
    191         uint256 holdings = totalHoldings();
    193         for (uint256 i = 0; i < amounts.length; ++i) {
    194             if (amounts[i] > 0)
    195             {
    196                 IERC20Metadata(tokens[i]).safeTransferFrom(
    197                     _msgSender(),
    198                     address(strategy),
    199                     amounts[i]
    200                 );
    201             }
    202         }
    203         uint256 sum = strategy.deposit(amounts);
    205         uint256 lpShares = 0;
    206         if (totalSupply() == 0) {
    207             lpShares = sum;
```


---

## CallToUnknown / `CTU_002` - 1205 FP

**GoodGhosting.sol :: adminFeeWithdraw** L202, view=0

```solidity
    186     function adminFeeWithdraw() external virtual onlyOwner whenGameIsCompleted {
    187         require(redeemed, "Funds not redeemed from external pool");
    188         require(!adminWithdraw, "Admin has already withdrawn");
    189         adminWithdraw = true;
    193         uint256 adminIncentiveAmount = 0;
    194         if (winners.length == 0 && totalIncentiveAmount > 0) {
    195             adminIncentiveAmount = totalIncentiveAmount;
    196         }
    198         emit AdminWithdrawal(owner(), totalGameInterest, adminFeeAmount, adminIncentiveAmount);
    200         if (adminFeeAmount > 0) {
    201             require(
>>  202                 IERC20(daiToken).transfer(owner(), adminFeeAmount),
    203                 "Fail to transfer ER20 tokens to admin"
    204             );
    205         }
    207         if (adminIncentiveAmount > 0) {
```

**GoodGhosting.sol :: adminFeeWithdraw** L209, view=0

```solidity
    186     function adminFeeWithdraw() external virtual onlyOwner whenGameIsCompleted {
    187         require(redeemed, "Funds not redeemed from external pool");
    188         require(!adminWithdraw, "Admin has already withdrawn");
    189         adminWithdraw = true;
    193         uint256 adminIncentiveAmount = 0;
    194         if (winners.length == 0 && totalIncentiveAmount > 0) {
    195             adminIncentiveAmount = totalIncentiveAmount;
    196         }
    198         emit AdminWithdrawal(owner(), totalGameInterest, adminFeeAmount, adminIncentiveAmount);
    200         if (adminFeeAmount > 0) {
    201             require(
    202                 IERC20(daiToken).transfer(owner(), adminFeeAmount),
    203                 "Fail to transfer ER20 tokens to admin"
    204             );
    205         }
    207         if (adminIncentiveAmount > 0) {
```

**GoodGhosting.sol :: earlyWithdraw** L251, view=0

```solidity
    226     function earlyWithdraw() external whenNotPaused whenGameIsNotCompleted {
    227         Player storage player = players[msg.sender];
    228         require(player.amountPaid > 0, "Player does not exist");
    229         require(!player.withdrawn, "Player has already withdrawn");
    230         player.withdrawn = true;
    231         activePlayersCount = activePlayersCount.sub(1);
    234         uint256 withdrawAmount =
    235             player.amountPaid.sub(
    236                 player.amountPaid.mul(earlyWithdrawalFee).div(100)
    237             );
    239         totalGamePrincipal = totalGamePrincipal.sub(player.amountPaid);
    240         uint256 currentSegment = getCurrentSegment();
    243         if (currentSegment == 0) {
    244             player.canRejoin = true;
    245         }
    247         emit EarlyWithdrawal(msg.sender, withdrawAmount, totalGamePrincipal);
```

**GoodGhosting.sol :: withdraw** L281, view=0

```solidity
    257     function withdraw() external virtual {
    258         Player storage player = players[msg.sender];
    259         require(player.amountPaid > 0, "Player does not exist");
    260         require(!player.withdrawn, "Player has already withdrawn");
    261         player.withdrawn = true;
    264         if (!redeemed) {
    265             redeemFromExternalPool();
    266         }
    268         uint256 payout = player.amountPaid;
    269         uint256 playerIncentive = 0;
    270         if (player.mostRecentSegmentPaid == lastSegment.sub(1)) {
    272             payout = payout.add(totalGameInterest.div(winners.length));
    274             if (totalIncentiveAmount > 0) {
    275                 playerIncentive = totalIncentiveAmount.div(winners.length);
    276             }
    277         }
    278         emit Withdrawal(msg.sender, payout, 0, playerIncentive);
```

**GoodGhosting.sol :: withdraw** L287, view=0

```solidity
    257     function withdraw() external virtual {
    258         Player storage player = players[msg.sender];
    259         require(player.amountPaid > 0, "Player does not exist");
    260         require(!player.withdrawn, "Player has already withdrawn");
    261         player.withdrawn = true;
    264         if (!redeemed) {
    265             redeemFromExternalPool();
    266         }
    268         uint256 payout = player.amountPaid;
    269         uint256 playerIncentive = 0;
    270         if (player.mostRecentSegmentPaid == lastSegment.sub(1)) {
    272             payout = payout.add(totalGameInterest.div(winners.length));
    274             if (totalIncentiveAmount > 0) {
    275                 playerIncentive = totalIncentiveAmount.div(winners.length);
    276             }
    277         }
    278         emit Withdrawal(msg.sender, payout, 0, playerIncentive);
```

**Endpoint.sol :: retryPayload** L140, view=0

```solidity
    127     function retryPayload(uint16 _srcChainId, bytes calldata _srcAddress, bytes calldata _payload) external override rec
    128         StoredPayload storage sp = storedPayload[_srcChainId][_srcAddress];
    129         require(sp.payloadHash != bytes32(0), "LayerZero: no stored payload");
    130         require(_payload.length == sp.payloadLength && keccak256(_payload) == sp.payloadHash, "LayerZero: invalid payloa
    132         address dstAddress = sp.dstAddress;
    134         sp.payloadLength = 0;
    135         sp.dstAddress = address(0);
    136         sp.payloadHash = bytes32(0);
    138         uint64 nonce = inboundNonce[_srcChainId][_srcAddress];
>>  140         ILayerZeroReceiver(dstAddress).lzReceive(_srcChainId, _srcAddress, nonce, _payload);
    141         emit PayloadCleared(_srcChainId, _srcAddress, nonce, dstAddress);
    142     }
```


---

## AccessControl / `ACC_V11_PRIV_FUNDS` - 805 FP

**GoodGhosting.sol :: adminFeeWithdraw** L202, view=0

```solidity
    186     function adminFeeWithdraw() external virtual onlyOwner whenGameIsCompleted {
    187         require(redeemed, "Funds not redeemed from external pool");
    188         require(!adminWithdraw, "Admin has already withdrawn");
    189         adminWithdraw = true;
    193         uint256 adminIncentiveAmount = 0;
    194         if (winners.length == 0 && totalIncentiveAmount > 0) {
    195             adminIncentiveAmount = totalIncentiveAmount;
    196         }
    198         emit AdminWithdrawal(owner(), totalGameInterest, adminFeeAmount, adminIncentiveAmount);
    200         if (adminFeeAmount > 0) {
    201             require(
>>  202                 IERC20(daiToken).transfer(owner(), adminFeeAmount),
    203                 "Fail to transfer ER20 tokens to admin"
    204             );
    205         }
    207         if (adminIncentiveAmount > 0) {
```

**GoodGhosting.sol :: earlyWithdraw** L251, view=0

```solidity
    226     function earlyWithdraw() external whenNotPaused whenGameIsNotCompleted {
    227         Player storage player = players[msg.sender];
    228         require(player.amountPaid > 0, "Player does not exist");
    229         require(!player.withdrawn, "Player has already withdrawn");
    230         player.withdrawn = true;
    231         activePlayersCount = activePlayersCount.sub(1);
    234         uint256 withdrawAmount =
    235             player.amountPaid.sub(
    236                 player.amountPaid.mul(earlyWithdrawalFee).div(100)
    237             );
    239         totalGamePrincipal = totalGamePrincipal.sub(player.amountPaid);
    240         uint256 currentSegment = getCurrentSegment();
    243         if (currentSegment == 0) {
    244             player.canRejoin = true;
    245         }
    247         emit EarlyWithdrawal(msg.sender, withdrawAmount, totalGamePrincipal);
```

**GoodGhosting.sol :: withdraw** L281, view=0

```solidity
    257     function withdraw() external virtual {
    258         Player storage player = players[msg.sender];
    259         require(player.amountPaid > 0, "Player does not exist");
    260         require(!player.withdrawn, "Player has already withdrawn");
    261         player.withdrawn = true;
    264         if (!redeemed) {
    265             redeemFromExternalPool();
    266         }
    268         uint256 payout = player.amountPaid;
    269         uint256 playerIncentive = 0;
    270         if (player.mostRecentSegmentPaid == lastSegment.sub(1)) {
    272             payout = payout.add(totalGameInterest.div(winners.length));
    274             if (totalIncentiveAmount > 0) {
    275                 playerIncentive = totalIncentiveAmount.div(winners.length);
    276             }
    277         }
    278         emit Withdrawal(msg.sender, payout, 0, playerIncentive);
```

**Relayer.sol :: validateTransactionProofV2** L66, view=0

```solidity
     65     function validateTransactionProofV2(uint16 _srcChainId, address _dstAddress, uint _gasLimit, bytes32 _blockHash, byt
>>   66         (bool sent, ) = _to.call{value: msg.value}("");
     67         require(sent, "Relayer: failed to send ether");
     68         uln.validateTransactionProof(_srcChainId, _dstAddress, _gasLimit, _blockHash, _transactionProof);
     69     }
```

**Zunami.sol :: delegateDeposit** L98, view=0

```solidity
     94     function delegateDeposit(uint256[3] memory amounts) external virtual isLocked {
     96         for (uint256 i = 0; i < amounts.length; ++i) {
     97             if (amounts[i] > 0) {
>>   98                 IERC20Metadata(tokens[i]).safeTransferFrom(
     99                     _msgSender(),
    100                     address(this),
    101                     amounts[i]
    102                 );
    103             }
    104         }
    105         accDepositPending[_msgSender()] = amounts;
    106         emit PendingDepositEvent(_msgSender(), amounts);
    107     }
```

**Zunami.sol :: completeDeposits** L143, view=0

```solidity
    120     function completeDeposits(address[] memory userList, uint256 pid)
    121     external virtual onlyOwner
    122     {
    123         IStrategy strategy = poolInfo[pid].strategy;
    124         uint256[3] memory totalAmounts;
    126         uint256 addHoldings = 0;
    127         uint256 holdings = totalHoldings();
    128         for (uint256 i = 0; i < userList.length; i++) {
    129             userCompleteHoldings.push(0);
    130             for (uint256 x = 0; x < totalAmounts.length; ++x) {
    131                 uint256 decimalsMultiplier = 1;
    132                 if (IERC20Metadata(tokens[x]).decimals() < 18) {
    133                     decimalsMultiplier =
    134                     10 ** (18 - IERC20Metadata(tokens[x]).decimals());
    135                 }
    136                 totalAmounts[x] += accDepositPending[userList[i]][x];
    137                 addHoldings += accDepositPending[userList[i]][x] * decimalsMultiplier;
    138                 userCompleteHoldings[i] += accDepositPending[userList[i]][x] * decimalsMultiplier;
    139             }
    140         }
    141         for (uint256 _i = 0; _i < POOL_ASSETS; ++_i) {
```


---

## Timestamp / `TIME_003` - 764 FP

**GoodGhosting.sol :: getCurrentSegment** L404, view=1

```solidity
    403     function getCurrentSegment() public view returns (uint256) {
>>  404         return block.timestamp.sub(firstSegmentStart).div(segmentLength);
    405     }
```

**Zunami.sol :: add** L273, view=0

```solidity
    270     function add(address _strategy) external virtual onlyOwner {
    271         poolInfo.push(PoolInfo({
    272         strategy : IStrategy(_strategy),
>>  273         startTime : block.timestamp + MIN_LOCK_TIME
    274         }));
    275     }
```

**AloeBlend.sol :: getRebalanceUrgency** L159, view=1

```solidity
    158     function getRebalanceUrgency() public view returns (uint32 urgency) {
>>  159         urgency = uint32(FullMath.mulDiv(10_000, block.timestamp - recenterTimestamp, 24 hours));
    160     }
```

**VEReward.sol :: addCheckpoint** L113, view=0

```solidity
    112     function addCheckpoint() internal {
>>  113         point_history.push(Point(block.timestamp, block.number));
    114     }
```

**VEReward.sol :: getCurrentEpochId** L360, view=1

```solidity
    359     function getCurrentEpochId() public view returns (uint) {
>>  360         uint currentEpochId = getEpochIdByTime(block.timestamp);
    361         return currentEpochId;
    362     }
```

**VEReward.sol :: getBlockByTimeWithoutLastCheckpoint** L372, view=1

```solidity
    366     function getBlockByTimeWithoutLastCheckpoint(uint _time) public view returns (uint) {
    367         if (point_history[point_history.length - 1].ts >= _time) {
    368             return getBlockByTime(_time);
    369         }
    370         Point memory point0 = point_history[point_history.length - 1];
    371         uint block_slope;
>>  372         block_slope = (BlockMultiplier * (block.number - point0.blk)) / (block.timestamp - point0.ts);
    373         uint dblock = (block_slope * (_time - point0.ts)) / BlockMultiplier;
    374         return point0.blk + dblock;
    375     }
```


---

## DoS / `DOS_V10_PUSH_OTHER` - 587 FP

**GoodGhosting.sol :: earlyWithdraw** L251, view=0

```solidity
    226     function earlyWithdraw() external whenNotPaused whenGameIsNotCompleted {
    227         Player storage player = players[msg.sender];
    228         require(player.amountPaid > 0, "Player does not exist");
    229         require(!player.withdrawn, "Player has already withdrawn");
    230         player.withdrawn = true;
    231         activePlayersCount = activePlayersCount.sub(1);
    234         uint256 withdrawAmount =
    235             player.amountPaid.sub(
    236                 player.amountPaid.mul(earlyWithdrawalFee).div(100)
    237             );
    239         totalGamePrincipal = totalGamePrincipal.sub(player.amountPaid);
    240         uint256 currentSegment = getCurrentSegment();
    243         if (currentSegment == 0) {
    244             player.canRejoin = true;
    245         }
    247         emit EarlyWithdrawal(msg.sender, withdrawAmount, totalGamePrincipal);
```

**GoodGhosting.sol :: withdraw** L287, view=0

```solidity
    257     function withdraw() external virtual {
    258         Player storage player = players[msg.sender];
    259         require(player.amountPaid > 0, "Player does not exist");
    260         require(!player.withdrawn, "Player has already withdrawn");
    261         player.withdrawn = true;
    264         if (!redeemed) {
    265             redeemFromExternalPool();
    266         }
    268         uint256 payout = player.amountPaid;
    269         uint256 playerIncentive = 0;
    270         if (player.mostRecentSegmentPaid == lastSegment.sub(1)) {
    272             payout = payout.add(totalGameInterest.div(winners.length));
    274             if (totalIncentiveAmount > 0) {
    275                 playerIncentive = totalIncentiveAmount.div(winners.length);
    276             }
    277         }
    278         emit Withdrawal(msg.sender, payout, 0, playerIncentive);
```

**GoodGhosting.sol :: withdraw** L281, view=0

```solidity
    257     function withdraw() external virtual {
    258         Player storage player = players[msg.sender];
    259         require(player.amountPaid > 0, "Player does not exist");
    260         require(!player.withdrawn, "Player has already withdrawn");
    261         player.withdrawn = true;
    264         if (!redeemed) {
    265             redeemFromExternalPool();
    266         }
    268         uint256 payout = player.amountPaid;
    269         uint256 playerIncentive = 0;
    270         if (player.mostRecentSegmentPaid == lastSegment.sub(1)) {
    272             payout = payout.add(totalGameInterest.div(winners.length));
    274             if (totalIncentiveAmount > 0) {
    275                 playerIncentive = totalIncentiveAmount.div(winners.length);
    276             }
    277         }
    278         emit Withdrawal(msg.sender, payout, 0, playerIncentive);
```

**GoodGhosting.sol :: redeemFromExternalPool** L361, view=0

```solidity
    347     function redeemFromExternalPool() public virtual whenGameIsCompleted {
    348         require(!redeemed, "Redeem operation already happened for the game");
    349         redeemed = true;
    351         if (adaiToken.balanceOf(address(this)) > 0) {
    352             lendingPool.withdraw(
    353                 address(daiToken),
    354                 type(uint256).max,
    355                 address(this)
    356             );
    357         }
    358         uint256 totalBalance = IERC20(daiToken).balanceOf(address(this));
    360         if (address(incentiveToken) != address(0)) {
>>  361             totalIncentiveAmount = IERC20(incentiveToken).balanceOf(address(this));
    362         }
    365         uint256 grossInterest = 0;
```

**GoodGhosting.sol :: redeemFromExternalPool** L358, view=0

```solidity
    347     function redeemFromExternalPool() public virtual whenGameIsCompleted {
    348         require(!redeemed, "Redeem operation already happened for the game");
    349         redeemed = true;
    351         if (adaiToken.balanceOf(address(this)) > 0) {
    352             lendingPool.withdraw(
    353                 address(daiToken),
    354                 type(uint256).max,
    355                 address(this)
    356             );
    357         }
>>  358         uint256 totalBalance = IERC20(daiToken).balanceOf(address(this));
    360         if (address(incentiveToken) != address(0)) {
    361             totalIncentiveAmount = IERC20(incentiveToken).balanceOf(address(this));
    362         }
    365         uint256 grossInterest = 0;
```

**Endpoint.sol :: retryPayload** L140, view=0

```solidity
    127     function retryPayload(uint16 _srcChainId, bytes calldata _srcAddress, bytes calldata _payload) external override rec
    128         StoredPayload storage sp = storedPayload[_srcChainId][_srcAddress];
    129         require(sp.payloadHash != bytes32(0), "LayerZero: no stored payload");
    130         require(_payload.length == sp.payloadLength && keccak256(_payload) == sp.payloadHash, "LayerZero: invalid payloa
    132         address dstAddress = sp.dstAddress;
    134         sp.payloadLength = 0;
    135         sp.dstAddress = address(0);
    136         sp.payloadHash = bytes32(0);
    138         uint64 nonce = inboundNonce[_srcChainId][_srcAddress];
>>  140         ILayerZeroReceiver(dstAddress).lzReceive(_srcChainId, _srcAddress, nonce, _payload);
    141         emit PayloadCleared(_srcChainId, _srcAddress, nonce, dstAddress);
    142     }
```


---

## UnusedReturn / `RET_V12_NAMED` - 582 FP

**GoodGhosting.sol :: redeemFromExternalPool** L352, view=0

```solidity
    347     function redeemFromExternalPool() public virtual whenGameIsCompleted {
    348         require(!redeemed, "Redeem operation already happened for the game");
    349         redeemed = true;
    351         if (adaiToken.balanceOf(address(this)) > 0) {
>>  352             lendingPool.withdraw(
    353                 address(daiToken),
    354                 type(uint256).max,
    355                 address(this)
    356             );
    357         }
    358         uint256 totalBalance = IERC20(daiToken).balanceOf(address(this));
    360         if (address(incentiveToken) != address(0)) {
    361             totalIncentiveAmount = IERC20(incentiveToken).balanceOf(address(this));
    362         }
    365         uint256 grossInterest = 0;
```

**Zunami.sol :: moveFunds** L292, view=0

```solidity
    277     function moveFunds(uint256 _from, uint256 _to)
    278     external virtual onlyOwner {
    279         IStrategy fromStrat = poolInfo[_from].strategy;
    280         IStrategy toStrat = poolInfo[_to].strategy;
    281         fromStrat.withdrawAll();
    282         uint256[3] memory amounts;
    283         for (uint256 i = 0; i < POOL_ASSETS; ++i) {
    284             amounts[i] = IERC20Metadata(tokens[i]).balanceOf(address(this));
    285             if (amounts[i] > 0) {
    286                 IERC20Metadata(tokens[i]).safeTransfer(
    287                     address(toStrat),
    288                     amounts[i]
    289                 );
    290             }
    291         }
>>  292         toStrat.deposit(amounts);
    293         uint256 transferLpAmount = fromStrat.getZunamiLpInStrat();
    294         fromStrat.updateZunamiLpInStrat(transferLpAmount, false);
    295         toStrat.updateZunamiLpInStrat(transferLpAmount, true);
    296     }
```

**AloeBlend.sol :: rebalance** L267, view=0

```solidity
    255     function rebalance(uint8 rewardToken) external nonReentrant {
    256         uint32 gasStart = uint32(gasleft());
    257         RebalanceCache memory cache;
    260         (cache.sqrtPriceX96, cache.tick, , , , , ) = UNI_POOL.slot0();
    261         cache.priceX96 = uint224(FullMath.mulDiv(cache.sqrtPriceX96, cache.sqrtPriceX96, Q96));
    263         cache.urgency = getRebalanceUrgency();
    265         Uniswap.Position memory _limit = limit;
    266         (uint128 liquidity, , , , ) = _limit.info(UNI_POOL);
>>  267         _limit.withdraw(UNI_POOL, liquidity);
    269         (uint256 inventory0, uint256 inventory1, uint256 fluid0, uint256 fluid1) = _getDetailedInventory(
    270             cache.sqrtPriceX96,
    271             false
    272         );
    273         uint256 ratio = FullMath.mulDiv(
    274             10_000,
    275             inventory0,
    276             inventory0 + FullMath.mulDiv(inventory1, Q96, cache.priceX96)
```

**AloeBlend.sol :: rebalance** L317, view=0

```solidity
    255     function rebalance(uint8 rewardToken) external nonReentrant {
    256         uint32 gasStart = uint32(gasleft());
    257         RebalanceCache memory cache;
    260         (cache.sqrtPriceX96, cache.tick, , , , , ) = UNI_POOL.slot0();
    261         cache.priceX96 = uint224(FullMath.mulDiv(cache.sqrtPriceX96, cache.sqrtPriceX96, Q96));
    263         cache.urgency = getRebalanceUrgency();
    265         Uniswap.Position memory _limit = limit;
    266         (uint128 liquidity, , , , ) = _limit.info(UNI_POOL);
    267         _limit.withdraw(UNI_POOL, liquidity);
    269         (uint256 inventory0, uint256 inventory1, uint256 fluid0, uint256 fluid1) = _getDetailedInventory(
    270             cache.sqrtPriceX96,
    271             false
    272         );
    273         uint256 ratio = FullMath.mulDiv(
    274             10_000,
    275             inventory0,
    276             inventory0 + FullMath.mulDiv(inventory1, Q96, cache.priceX96)
```

**AloeBlend.sol :: recenter** L372, view=0

```solidity
    359     function recenter(
    360         RebalanceCache memory cache,
    361         uint256 inventory0,
    362         uint256 inventory1
    363     ) private {
    364         Uniswap.Position memory _primary = primary;
    366         uint256 sigma = volatilityOracle.estimate24H(UNI_POOL, cache.sqrtPriceX96, cache.tick);
    367         cache.w = _computeNextPositionWidth(sigma);
    370         {
    371             (uint128 liquidity, , , , ) = _primary.info(UNI_POOL);
>>  372             (, , uint256 earned0, uint256 earned1) = _primary.withdraw(UNI_POOL, liquidity);
    373             _earmarkSomeForMaintenance(earned0, earned1);
    374         }
    377         uint256 amount0;
    378         uint256 amount1;
    379         cache.w = cache.w >> 1;
    380         (amount0, amount1, cache.magic) = _computeAmountsForPrimary(inventory0, inventory1, cache.priceX96, cache.w);
```

**AloeBlend.sol :: recenter** L401, view=0

```solidity
    359     function recenter(
    360         RebalanceCache memory cache,
    361         uint256 inventory0,
    362         uint256 inventory1
    363     ) private {
    364         Uniswap.Position memory _primary = primary;
    366         uint256 sigma = volatilityOracle.estimate24H(UNI_POOL, cache.sqrtPriceX96, cache.tick);
    367         cache.w = _computeNextPositionWidth(sigma);
    370         {
    371             (uint128 liquidity, , , , ) = _primary.info(UNI_POOL);
    372             (, , uint256 earned0, uint256 earned1) = _primary.withdraw(UNI_POOL, liquidity);
    373             _earmarkSomeForMaintenance(earned0, earned1);
    374         }
    377         uint256 amount0;
    378         uint256 amount1;
    379         cache.w = cache.w >> 1;
    380         (amount0, amount1, cache.magic) = _computeAmountsForPrimary(inventory0, inventory1, cache.priceX96, cache.w);
```


---

## UnusedReturn / `RET_002` - 522 FP

**Endpoint.sol :: retryPayload** L140, view=0

```solidity
    127     function retryPayload(uint16 _srcChainId, bytes calldata _srcAddress, bytes calldata _payload) external override rec
    128         StoredPayload storage sp = storedPayload[_srcChainId][_srcAddress];
    129         require(sp.payloadHash != bytes32(0), "LayerZero: no stored payload");
    130         require(_payload.length == sp.payloadLength && keccak256(_payload) == sp.payloadHash, "LayerZero: invalid payloa
    132         address dstAddress = sp.dstAddress;
    134         sp.payloadLength = 0;
    135         sp.dstAddress = address(0);
    136         sp.payloadHash = bytes32(0);
    138         uint64 nonce = inboundNonce[_srcChainId][_srcAddress];
>>  140         ILayerZeroReceiver(dstAddress).lzReceive(_srcChainId, _srcAddress, nonce, _payload);
    141         emit PayloadCleared(_srcChainId, _srcAddress, nonce, dstAddress);
    142     }
```

**Zunami.sol :: completeDeposits** L143, view=0

```solidity
    120     function completeDeposits(address[] memory userList, uint256 pid)
    121     external virtual onlyOwner
    122     {
    123         IStrategy strategy = poolInfo[pid].strategy;
    124         uint256[3] memory totalAmounts;
    126         uint256 addHoldings = 0;
    127         uint256 holdings = totalHoldings();
    128         for (uint256 i = 0; i < userList.length; i++) {
    129             userCompleteHoldings.push(0);
    130             for (uint256 x = 0; x < totalAmounts.length; ++x) {
    131                 uint256 decimalsMultiplier = 1;
    132                 if (IERC20Metadata(tokens[x]).decimals() < 18) {
    133                     decimalsMultiplier =
    134                     10 ** (18 - IERC20Metadata(tokens[x]).decimals());
    135                 }
    136                 totalAmounts[x] += accDepositPending[userList[i]][x];
    137                 addHoldings += accDepositPending[userList[i]][x] * decimalsMultiplier;
    138                 userCompleteHoldings[i] += accDepositPending[userList[i]][x] * decimalsMultiplier;
    139             }
    140         }
    141         for (uint256 _i = 0; _i < POOL_ASSETS; ++_i) {
```

**Zunami.sol :: claimManagementFees** L266, view=0

```solidity
    264     function claimManagementFees(address strategyAddr) external virtual onlyOwner
    265     {
>>  266         IStrategy(strategyAddr).claimManagementFees();
    267     }
```

**Zunami.sol :: pendingDepositRemove** L350, view=0

```solidity
    347     function pendingDepositRemove() external virtual {
    348         for (uint256 i = 0; i < POOL_ASSETS; ++i) {
    349             if (accDepositPending[_msgSender()][i] > 0) {
>>  350                 IERC20Metadata(tokens[i]).safeTransfer(_msgSender(), accDepositPending[_msgSender()][i]);
    351             }
    352         }
    353         accDepositPending[_msgSender()] = [0, 0, 0];
    354     }
```

**DeltaNeutralVault.sol :: _doWork** L568, view=0

```solidity
    540   function _doWork(bytes memory _data) internal {
    542     if (stableVaultPosId == 0 || assetVaultPosId == 0) {
    543       revert PositionsNotInitialized();
    544     }
    547     (
    548       address payable _vault,
    549       uint256 _posId,
    550       address _worker,
    551       uint256 _principalAmount,
    552       uint256 _borrowAmount,
    553       uint256 _maxReturn,
    554       bytes memory _workData
    555     ) = abi.decode(_data, (address, uint256, address, uint256, uint256, uint256, bytes));
    557     if ( !OPENING  &&
    558       !((_vault == stableVault && _posId == stableVaultPosId) || (_vault == assetVault && _posId == assetVaultPosId))
    559     ) {
    560       revert InvalidPositions({ _vault: _vault, _positionId: _posId });
    561     }
```

**VEReward.sol :: withdrawFee** L146, view=0

```solidity
    145     function withdrawFee(uint amount) external onlyAdmin {
>>  146         IERC20(rewardToken).safeTransfer(admin, amount);
    147     }
```


---

## DoSGas / `GAS_002` - 521 FP

**Zunami.sol :: delegateDeposit** L96, view=0

```solidity
     94     function delegateDeposit(uint256[3] memory amounts) external virtual isLocked {
>>   96         for (uint256 i = 0; i < amounts.length; ++i) {
     97             if (amounts[i] > 0) {
     98                 IERC20Metadata(tokens[i]).safeTransferFrom(
     99                     _msgSender(),
    100                     address(this),
    101                     amounts[i]
    102                 );
    103             }
    104         }
    105         accDepositPending[_msgSender()] = amounts;
    106         emit PendingDepositEvent(_msgSender(), amounts);
    107     }
```

**Zunami.sol :: completeDeposits** L128, view=0

```solidity
    120     function completeDeposits(address[] memory userList, uint256 pid)
    121     external virtual onlyOwner
    122     {
    123         IStrategy strategy = poolInfo[pid].strategy;
    124         uint256[3] memory totalAmounts;
    126         uint256 addHoldings = 0;
    127         uint256 holdings = totalHoldings();
>>  128         for (uint256 i = 0; i < userList.length; i++) {
    129             userCompleteHoldings.push(0);
    130             for (uint256 x = 0; x < totalAmounts.length; ++x) {
    131                 uint256 decimalsMultiplier = 1;
    132                 if (IERC20Metadata(tokens[x]).decimals() < 18) {
    133                     decimalsMultiplier =
    134                     10 ** (18 - IERC20Metadata(tokens[x]).decimals());
    135                 }
    136                 totalAmounts[x] += accDepositPending[userList[i]][x];
    137                 addHoldings += accDepositPending[userList[i]][x] * decimalsMultiplier;
    138                 userCompleteHoldings[i] += accDepositPending[userList[i]][x] * decimalsMultiplier;
    139             }
    140         }
    141         for (uint256 _i = 0; _i < POOL_ASSETS; ++_i) {
```

**Zunami.sol :: completeDeposits** L130, view=0

```solidity
    120     function completeDeposits(address[] memory userList, uint256 pid)
    121     external virtual onlyOwner
    122     {
    123         IStrategy strategy = poolInfo[pid].strategy;
    124         uint256[3] memory totalAmounts;
    126         uint256 addHoldings = 0;
    127         uint256 holdings = totalHoldings();
    128         for (uint256 i = 0; i < userList.length; i++) {
    129             userCompleteHoldings.push(0);
>>  130             for (uint256 x = 0; x < totalAmounts.length; ++x) {
    131                 uint256 decimalsMultiplier = 1;
    132                 if (IERC20Metadata(tokens[x]).decimals() < 18) {
    133                     decimalsMultiplier =
    134                     10 ** (18 - IERC20Metadata(tokens[x]).decimals());
    135                 }
    136                 totalAmounts[x] += accDepositPending[userList[i]][x];
    137                 addHoldings += accDepositPending[userList[i]][x] * decimalsMultiplier;
    138                 userCompleteHoldings[i] += accDepositPending[userList[i]][x] * decimalsMultiplier;
    139             }
    140         }
    141         for (uint256 _i = 0; _i < POOL_ASSETS; ++_i) {
```

**Zunami.sol :: completeDeposits** L150, view=0

```solidity
    120     function completeDeposits(address[] memory userList, uint256 pid)
    121     external virtual onlyOwner
    122     {
    123         IStrategy strategy = poolInfo[pid].strategy;
    124         uint256[3] memory totalAmounts;
    126         uint256 addHoldings = 0;
    127         uint256 holdings = totalHoldings();
    128         for (uint256 i = 0; i < userList.length; i++) {
    129             userCompleteHoldings.push(0);
    130             for (uint256 x = 0; x < totalAmounts.length; ++x) {
    131                 uint256 decimalsMultiplier = 1;
    132                 if (IERC20Metadata(tokens[x]).decimals() < 18) {
    133                     decimalsMultiplier =
    134                     10 ** (18 - IERC20Metadata(tokens[x]).decimals());
    135                 }
    136                 totalAmounts[x] += accDepositPending[userList[i]][x];
    137                 addHoldings += accDepositPending[userList[i]][x] * decimalsMultiplier;
    138                 userCompleteHoldings[i] += accDepositPending[userList[i]][x] * decimalsMultiplier;
    139             }
    140         }
    141         for (uint256 _i = 0; _i < POOL_ASSETS; ++_i) {
```

**Zunami.sol :: completeWithdrawals** L174, view=0

```solidity
    169     function completeWithdrawals(uint256 withdrawalsToComplete, uint256 pid)
    170     external virtual onlyOwner
    171     {
    172         uint256 maxWithdrawals = withdrawalsToComplete < pendingWithdrawals.length
    173         ? withdrawalsToComplete : pendingWithdrawals.length;
>>  174         for (uint256 i = 0; i < maxWithdrawals && pendingWithdrawals.length > 0; i++) {
    175             delegatedWithdrawal(
    176                 pendingWithdrawals[0].withdrawer,
    177                 pendingWithdrawals[0].lpAmount,
    178                 pendingWithdrawals[0].minAmounts,
    179                 pid
    180             );
    181             pendingWithdrawals[0] = pendingWithdrawals[pendingWithdrawals.length - 1];
    182             pendingWithdrawals.pop();
    183         }
    184     }
```

**Zunami.sol :: deposit** L193, view=0

```solidity
    186     function deposit(uint256[3] memory amounts, uint256 pid)
    187     external virtual isLocked returns (uint256)
    188     {
    189         IStrategy strategy = poolInfo[pid].strategy;
    190         require(block.timestamp >= poolInfo[pid].startTime, "Zunami: strategy not started yet!");
    191         uint256 holdings = totalHoldings();
>>  193         for (uint256 i = 0; i < amounts.length; ++i) {
    194             if (amounts[i] > 0)
    195             {
    196                 IERC20Metadata(tokens[i]).safeTransferFrom(
    197                     _msgSender(),
    198                     address(strategy),
    199                     amounts[i]
    200                 );
    201             }
    202         }
    203         uint256 sum = strategy.deposit(amounts);
    205         uint256 lpShares = 0;
    206         if (totalSupply() == 0) {
    207             lpShares = sum;
```


---

## Timestamp / `TIME_001` - 482 FP

**Zunami.sol :: deposit** L190, view=0

```solidity
    186     function deposit(uint256[3] memory amounts, uint256 pid)
    187     external virtual isLocked returns (uint256)
    188     {
    189         IStrategy strategy = poolInfo[pid].strategy;
>>  190         require(block.timestamp >= poolInfo[pid].startTime, "Zunami: strategy not started yet!");
    191         uint256 holdings = totalHoldings();
    193         for (uint256 i = 0; i < amounts.length; ++i) {
    194             if (amounts[i] > 0)
    195             {
    196                 IERC20Metadata(tokens[i]).safeTransferFrom(
    197                     _msgSender(),
    198                     address(strategy),
    199                     amounts[i]
    200                 );
    201             }
    202         }
    203         uint256 sum = strategy.deposit(amounts);
    205         uint256 lpShares = 0;
    206         if (totalSupply() == 0) {
    207             lpShares = sum;
```

**VEReward.sol :: addEpoch** L157, view=0

```solidity
    156     function addEpoch(uint startTime, uint endTime, uint totalReward) external onlyAdmin returns(uint, uint) {
>>  157         assert(block.timestamp < endTime && startTime < endTime);
    158         if (epochInfo.length > 0) {
    159             require(epochInfo[epochInfo.length - 1].endTime <= startTime);
    160         }
    161         (uint epochId, uint accurateTotalReward) = _addEpoch(startTime, endTime, totalReward);
    162         uint lastPointTime = point_history[point_history.length - 1].ts;
    163         if (lastPointTime < block.timestamp) {
    164             addCheckpoint();
    165         }
    166         emit LogAddEpoch(epochId, epochInfo[epochId]);
    167         return (epochId, accurateTotalReward);
    168     }
```

**VEReward.sol :: addEpoch** L163, view=0

```solidity
    156     function addEpoch(uint startTime, uint endTime, uint totalReward) external onlyAdmin returns(uint, uint) {
    157         assert(block.timestamp < endTime && startTime < endTime);
    158         if (epochInfo.length > 0) {
    159             require(epochInfo[epochInfo.length - 1].endTime <= startTime);
    160         }
    161         (uint epochId, uint accurateTotalReward) = _addEpoch(startTime, endTime, totalReward);
    162         uint lastPointTime = point_history[point_history.length - 1].ts;
>>  163         if (lastPointTime < block.timestamp) {
    164             addCheckpoint();
    165         }
    166         emit LogAddEpoch(epochId, epochInfo[epochId]);
    167         return (epochId, accurateTotalReward);
    168     }
```

**VEReward.sol :: addEpochBatch** L175, view=0

```solidity
    174     function addEpochBatch(uint startTime, uint endTime, uint epochLength, uint totalReward) external onlyAdmin returns(
>>  175         assert(block.timestamp < endTime && startTime < endTime);
    176         if (epochInfo.length > 0) {
    177             require(epochInfo[epochInfo.length - 1].endTime <= startTime);
    178         }
    179         uint numberOfEpoch = (endTime + 1 - startTime) / epochLength;
    180         uint _reward = totalReward / numberOfEpoch;
    181         uint _start = startTime;
    182         uint _end;
    183         uint _epochId;
    184         uint accurateTR;
    185         for (uint i = 0; i < numberOfEpoch; i++) {
    186             _end = _start + epochLength;
    187             (_epochId, accurateTR) = _addEpoch(_start, _end, _reward);
    188             _start = _end;
    189         }
    190         uint lastPointTime = point_history[point_history.length - 1].ts;
    191         if (lastPointTime < block.timestamp) {
    192             addCheckpoint();
    193         }
    194         emit LogAddEpoch(startTime, _end, epochLength, _epochId + 1 - numberOfEpoch);
    195         return (_epochId + 1 - numberOfEpoch, _epochId, accurateTR * numberOfEpoch);
```

**VEReward.sol :: addEpochBatch** L191, view=0

```solidity
    174     function addEpochBatch(uint startTime, uint endTime, uint epochLength, uint totalReward) external onlyAdmin returns(
    175         assert(block.timestamp < endTime && startTime < endTime);
    176         if (epochInfo.length > 0) {
    177             require(epochInfo[epochInfo.length - 1].endTime <= startTime);
    178         }
    179         uint numberOfEpoch = (endTime + 1 - startTime) / epochLength;
    180         uint _reward = totalReward / numberOfEpoch;
    181         uint _start = startTime;
    182         uint _end;
    183         uint _epochId;
    184         uint accurateTR;
    185         for (uint i = 0; i < numberOfEpoch; i++) {
    186             _end = _start + epochLength;
    187             (_epochId, accurateTR) = _addEpoch(_start, _end, _reward);
    188             _start = _end;
    189         }
    190         uint lastPointTime = point_history[point_history.length - 1].ts;
>>  191         if (lastPointTime < block.timestamp) {
    192             addCheckpoint();
    193         }
    194         emit LogAddEpoch(startTime, _end, epochLength, _epochId + 1 - numberOfEpoch);
    195         return (_epochId + 1 - numberOfEpoch, _epochId, accurateTR * numberOfEpoch);
```

**VEReward.sol :: updateEpochReward** L211, view=0

```solidity
    210     function updateEpochReward(uint epochId, uint totalReward) external onlyAdmin {
>>  211         require(block.timestamp < epochInfo[epochId].startTime);
    212         epochInfo[epochId].rewardPerSecond = totalReward * RewardMultiplier / (epochInfo[epochId].endTime - epochInfo[ep
    213     }
```


---

## IntegerOU / `INT_011` - 459 FP

**ImpossibleWrappedToken.sol :: transferFrom** L134, view=0

```solidity
    121     function transferFrom(
    122         address src,
    123         address dst,
    124         uint256 wad
    125     ) public override returns (bool) {
    126         require(balanceOf[src] >= wad, '');
    128         if (src != msg.sender && allowance[src][msg.sender] != uint256(-1)) {
    129             require(allowance[src][msg.sender] >= wad, 'ImpossibleWrapper: INSUFF_ALLOWANCE');
    130             allowance[src][msg.sender] -= wad;
    131         }
    133         balanceOf[src] -= wad;
>>  134         balanceOf[dst] += wad;
    136         emit Transfer(src, dst, wad);
    138         return true;
    139     }
```

**Crowdsale.sol :: preallocate** L68, view=0

```solidity
     65   function preallocate(address receiver, uint fullTokens, uint weiPrice) public onlyOwner {
     67     uint tokenAmount = fullTokens * 10**token.decimals();
>>   68     uint weiAmount = weiPrice * fullTokens;
     70     weiRaised = weiRaised.plus(weiAmount);
     71     tokensSold = tokensSold.plus(tokenAmount);
     73     investedAmountOf[receiver] = investedAmountOf[receiver].plus(weiAmount);
     74     tokenAmountOf[receiver] = tokenAmountOf[receiver].plus(tokenAmount);
     76     assignTokens(receiver, tokenAmount);
     79     Invested(receiver, weiAmount, tokenAmount, 0);
     80   }
```

**Gifto_TGE.sol :: FunctionDefinition** L152, view=0

```solidity
    140     function buyGifto()
    141         public
    142         payable
    143         onSale
    144         validValue
    145         validInvestor {
    147         if (deposit[msg.sender] == 0){
    149             buyers.push(msg.sender);
    150         }
>>  152         deposit[msg.sender] += msg.value;
    154         owner.transfer(msg.value);
    155     }
```

**Gifto_TGE.sol :: FunctionDefinition** L193, view=0

```solidity
    189     function setIcoPercent(uint256 newIcoPercent)
    190         public
    191         onlyOwner {
    192         _icoPercent = newIcoPercent;
>>  193         _icoSupply = _totalSupply * _icoPercent / 100;
    194     }
```

**Gifto_TGE.sol :: FunctionDefinition** L286, view=0

```solidity
    277     function deliveryToken(uint a, uint b)
    278         public
    279         onlyOwner
    280         validRange(a, b) {
    282         require(balances[owner] >= _icoSupply);
    283         for (uint i = a; i <= b; i++){
    284             if(approvedInvestorList[buyers[i]]){
>>  286                 uint256 requestedUnits = (deposit[buyers[i]] * _originalBuyPrice) / 10**18;
    289                 if(requestedUnits <= _icoSupply && requestedUnits > 0 ){
    291                     balances[owner] -= requestedUnits;
    292                     balances[buyers[i]] += requestedUnits;
    293                     _icoSupply -= requestedUnits;
    296                     Transfer(owner, buyers[i], requestedUnits);
```

**Gifto_TGE.sol :: FunctionDefinition** L346, view=0

```solidity
    334     function transferFrom(
    335         address _from,
    336         address _to,
    337         uint256 _amount
    338     )
    339     public
    340     returns (bool success) {
    341         if (balances[_from] >= _amount
    342             && allowed[_from][msg.sender] >= _amount
    343             && _amount > 0
    344             && balances[_to] + _amount > balances[_to]) {
    345             balances[_from] -= _amount;
>>  346             allowed[_from][msg.sender] -= _amount;
    347             balances[_to] += _amount;
    348             Transfer(_from, _to, _amount);
    349             return true;
    350         } else {
    351             return false;
    352         }
    353     }
```


---

## DoS / `DOS_V10_PUSH_ADMIN` - 424 FP

**GoodGhosting.sol :: adminFeeWithdraw** L209, view=0

```solidity
    186     function adminFeeWithdraw() external virtual onlyOwner whenGameIsCompleted {
    187         require(redeemed, "Funds not redeemed from external pool");
    188         require(!adminWithdraw, "Admin has already withdrawn");
    189         adminWithdraw = true;
    193         uint256 adminIncentiveAmount = 0;
    194         if (winners.length == 0 && totalIncentiveAmount > 0) {
    195             adminIncentiveAmount = totalIncentiveAmount;
    196         }
    198         emit AdminWithdrawal(owner(), totalGameInterest, adminFeeAmount, adminIncentiveAmount);
    200         if (adminFeeAmount > 0) {
    201             require(
    202                 IERC20(daiToken).transfer(owner(), adminFeeAmount),
    203                 "Fail to transfer ER20 tokens to admin"
    204             );
    205         }
    207         if (adminIncentiveAmount > 0) {
```

**GoodGhosting.sol :: adminFeeWithdraw** L202, view=0

```solidity
    186     function adminFeeWithdraw() external virtual onlyOwner whenGameIsCompleted {
    187         require(redeemed, "Funds not redeemed from external pool");
    188         require(!adminWithdraw, "Admin has already withdrawn");
    189         adminWithdraw = true;
    193         uint256 adminIncentiveAmount = 0;
    194         if (winners.length == 0 && totalIncentiveAmount > 0) {
    195             adminIncentiveAmount = totalIncentiveAmount;
    196         }
    198         emit AdminWithdrawal(owner(), totalGameInterest, adminFeeAmount, adminIncentiveAmount);
    200         if (adminFeeAmount > 0) {
    201             require(
>>  202                 IERC20(daiToken).transfer(owner(), adminFeeAmount),
    203                 "Fail to transfer ER20 tokens to admin"
    204             );
    205         }
    207         if (adminIncentiveAmount > 0) {
```

**DeltaNeutralVault.sol :: initPositions** L172, view=0

```solidity
    160   function initPositions(
    161     uint256 _minShareReceive,
    162     uint256 _stableTokenAmount,
    163     uint256 _assetTokenAmount,
    164     bytes calldata _data
    165   ) external payable onlyOwner {
    166     if (stableVaultPosId != 0 || assetVaultPosId != 0) {
    167       revert PositionsAlreadyInitialized();
    168     }
    170     OPENING = true;
    171     stableVaultPosId = IVault(stableVault).nextPositionID();
>>  172     assetVaultPosId = IVault(assetVault).nextPositionID();
    174     deposit(msg.sender, _minShareReceive, _stableTokenAmount, _assetTokenAmount, _data);
    176     OPENING = false;
    178     emit LogInitializePositions(msg.sender, stableVaultPosId, assetVaultPosId);
    179   }
```

**DeltaNeutralVault.sol :: initPositions** L171, view=0

```solidity
    160   function initPositions(
    161     uint256 _minShareReceive,
    162     uint256 _stableTokenAmount,
    163     uint256 _assetTokenAmount,
    164     bytes calldata _data
    165   ) external payable onlyOwner {
    166     if (stableVaultPosId != 0 || assetVaultPosId != 0) {
    167       revert PositionsAlreadyInitialized();
    168     }
    170     OPENING = true;
>>  171     stableVaultPosId = IVault(stableVault).nextPositionID();
    172     assetVaultPosId = IVault(assetVault).nextPositionID();
    174     deposit(msg.sender, _minShareReceive, _stableTokenAmount, _assetTokenAmount, _data);
    176     OPENING = false;
    178     emit LogInitializePositions(msg.sender, stableVaultPosId, assetVaultPosId);
    179   }
```

**DeltaNeutralVault.sol :: _doWork** L568, view=0

```solidity
    540   function _doWork(bytes memory _data) internal {
    542     if (stableVaultPosId == 0 || assetVaultPosId == 0) {
    543       revert PositionsNotInitialized();
    544     }
    547     (
    548       address payable _vault,
    549       uint256 _posId,
    550       address _worker,
    551       uint256 _principalAmount,
    552       uint256 _borrowAmount,
    553       uint256 _maxReturn,
    554       bytes memory _workData
    555     ) = abi.decode(_data, (address, uint256, address, uint256, uint256, uint256, bytes));
    557     if ( !OPENING  &&
    558       !((_vault == stableVault && _posId == stableVaultPosId) || (_vault == assetVault && _posId == assetVaultPosId))
    559     ) {
    560       revert InvalidPositions({ _vault: _vault, _positionId: _posId });
    561     }
```

**DeltaNeutralVault.sol :: claim** L578, view=0

```solidity
    576   function claim() external returns (uint256, uint256) {
    577     uint256 rewardStableVault = _claim(IVault(stableVault).fairLaunchPoolId());
>>  578     uint256 rewardAssetVault = _claim(IVault(assetVault).fairLaunchPoolId());
    579   }
```


---

## UnusedReturn / `RET_001` - 389 FP

**ApeVault.sol :: apeWithdraw** L149, view=0

```solidity
    143 	function apeWithdraw(uint256 _shareAmount, bool _underlying) external onlyOwner {
    144 		uint256 underlyingAmount = _shareValue(_shareAmount);
    145 		require(underlyingAmount <= underlyingValue, "underlying amount higher than vault value");
    147 		address router = ApeRegistry(apeRegistry).router();
    148 		underlyingValue -= underlyingAmount;
>>  149 		vault.transfer(router, _shareAmount);
    150 		ApeRouter(router).delegateWithdrawal(owner(), address(this), vault.token(), _shareAmount, _underlying);
    151 	}
```

**ApeVault.sol :: exitVaultToken** L162, view=0

```solidity
    158 	function exitVaultToken(bool _underlying) external onlyOwner {
    159 		underlyingValue = 0;
    160 		uint256 totalShares = vault.balanceOf(address(this));
    161 		address router = ApeRegistry(apeRegistry).router();
>>  162 		vault.transfer(router, totalShares);
    163 		ApeRouter(router).delegateWithdrawal(owner(), address(this), vault.token(), totalShares, _underlying);
    164 	}
```

**ApeVault.sol :: _tapBase** L223, view=0

```solidity
    216 	function _tapBase(uint256 _tapValue, address _recipient) internal {
    217 		uint256 underlyingTapValue = _shareValue(_tapValue);
    218 		uint256 profit_ = profit();
    219 		uint256 fee = FeeRegistry(ApeRegistry(apeRegistry).feeRegistry()).getVariableFee(profit_, underlyingTapValue);
    220 		uint256 finalTapValue = underlyingTapValue + underlyingTapValue * fee / TOTAL_SHARES;
    221 		if (finalTapValue > profit_)
    222 			underlyingValue -= finalTapValue - profit_;
>>  223 		vault.transfer(_recipient, _tapValue);
    224 		vault.transfer(ApeRegistry(apeRegistry).treasury(), _tapValue * fee / TOTAL_SHARES);
    225 	}
```

**ApeVault.sol :: _tapSimpleToken** L235, view=0

```solidity
    233 	function _tapSimpleToken(uint256 _tapValue, address _recipient) internal {
    234 		uint256 feeAmount = _tapValue * FeeRegistry(ApeRegistry(apeRegistry).feeRegistry()).staticFee() / TOTAL_SHARES;
>>  235 		simpleToken.transfer(_recipient, _tapValue);
    236 		simpleToken.transfer(ApeRegistry(apeRegistry).treasury(), feeAmount);
    237 	}
```

**Comptroller.sol :: grantCompInternal** L1273, view=0

```solidity
   1269     function grantCompInternal(address user, uint amount) internal returns (uint) {
   1270         Comp comp = Comp(getCompAddress());
   1271         uint compRemaining = comp.balanceOf(address(this));
   1272         if (amount > 0 && amount <= compRemaining) {
>> 1273             comp.transfer(user, amount);
   1274             return 0;
   1275         }
   1276         return amount;
   1277     }
```

**MultiplyProxyActions.sol :: increaseMultipleDepositDai** L226, view=0

```solidity
    217   function increaseMultipleDepositDai(
    218     ExchangeData calldata exchangeData,
    219     CdpData memory cdpData,
    220     AddressRegistry calldata addressRegistry
    221   )
    222     public
    223     logMethodName("increaseMultipleDepositDai", cdpData, addressRegistry.multiplyProxyActions)
    224   {
    225     if (cdpData.skipFL) {
>>  226       IERC20(DAI).transferFrom(msg.sender, address(this), cdpData.depositDai);
    227     } else {
    228       IERC20(DAI).transferFrom(
    229         msg.sender,
    230         addressRegistry.multiplyProxyActions,
    231         cdpData.depositDai
    232       );
    233     }
    234     increaseMultipleInternal(exchangeData, cdpData, addressRegistry);
    235   }
```

