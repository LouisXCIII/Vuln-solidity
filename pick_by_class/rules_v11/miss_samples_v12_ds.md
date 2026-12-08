# Miss samples - v12_ds

An L1 miss: an annotated function where no anchor of its class fired. `wrong_class` means some other
class's anchor did fire (the region was found, the class was named wrongly); `no_anchor` means nothing
fired at all. Complete index: `miss_registry_v12_ds.tsv.gz`.

| class | wrong_class | no_anchor | total |
|---|---:|---:|---:|
| Reentrancy | 47 | 22 | 69 |
| TOD | 29 | 30 | 59 |
| IntegerOU | 20 | 33 | 53 |
| DoSGas | 28 | 16 | 44 |
| UnusedReturn | 24 | 9 | 33 |
| AccessControl | 11 | 12 | 23 |
| DoS | 17 | 2 | 19 |
| Timestamp | 9 | 4 | 13 |
| CallToUnknown | 0 | 5 | 5 |

---

## Reentrancy / wrong_class - 47

**ImpossibleWrappedToken.sol :: deposit** L66-73, fired=DoS

```solidity
>>   66     function deposit(address dst) public override returns (uint256 transferAmt) {
>>   67         uint256 balance = IERC20(underlying).balanceOf(address(this));
>>   68         transferAmt = balance.sub(underlyingBalance);
>>   69         uint256 wad = transferAmt.mul(ratioNum).div(ratioDenom);
>>   70         _deposit(dst, wad);
>>   71         underlyingBalance = balance;
>>   72         emit Transfer(address(0), dst, wad);
>>   73     }
```

**ve.sol :: withdraw** L1080-1104, fired=AccessControl|CallToUnknown|DoS|IntegerOU|Timestamp

```solidity
   1080     function withdraw(uint _tokenId) external nonreentrant {
   1081         assert(_isApprovedOrOwner(msg.sender, _tokenId));
   1082         require(attachments[_tokenId] == 0 && !voted[_tokenId], "attached");
   1084         LockedBalance memory _locked = locked[_tokenId];
   1085         require(block.timestamp >= _locked.end, "The lock didn't expire");
   1086         uint value = uint(int256(_locked.amount));
   1088         locked[_tokenId] = LockedBalance(0,0);
   1089         uint supply_before = supply;
   1090         supply = supply_before - value;
   1095         _checkpoint(_tokenId, _locked, LockedBalance(0,0));
>> 1097         assert(IERC20(token).transfer(msg.sender, value));
>> 1100         _burn(_tokenId);
```

**CommunityVault.sol :: setAllowance** L17-22, fired=UnusedReturn

```solidity
     17     function setAllowance(address spender, uint amount) public onlyOwner {
>>   19         _bond.approve(spender, amount);
     21         emit SetAllowance(msg.sender, spender, amount);
     22     }
```

**wHakka.sol :: FunctionDefinition** L577-594, fired=AccessControl|Timestamp

```solidity
>>  577     function unstake(address to, uint256 index, uint256 wAmount) public returns (uint256 amount) {
>>  578         vault storage v = vaults[msg.sender][index];
>>  580         require(block.timestamp >= v.unlockTime, "locked");
>>  581         require(wAmount <= v.wAmount, "exceed locked amount");
>>  582         amount = wAmount.mul(v.hakkaAmount).div(v.wAmount);
>>  584         v.hakkaAmount = v.hakkaAmount.sub(amount);
    585         v.wAmount = v.wAmount.sub(wAmount);
    587         stakedHakka[msg.sender] = stakedHakka[msg.sender].sub(amount);
    588         votingPower[msg.sender] = votingPower[msg.sender].sub(wAmount);
    590         _burn(msg.sender, wAmount);
    591         Hakka.safeTransfer(to, amount);
    593         emit Unstake(msg.sender, to, amount, wAmount);
    594     }
```

**SpaceMonkey.sol :: transfer** L53-64, fired=CallToUnknown|UnusedReturn

```solidity
>>   53   function transfer(address recipient, uint256 amount, bytes calldata data) external returns (bool) {
>>   54       if(recipient.isContract()) {
>>   55           require(_msgSender() != address(0), "ERC20: transfer from the zero address");
>>   56           require(recipient != address(0), "ERC20: transfer to the zero address");
>>   58           _transfer(_msgSender(), recipient, amount);
>>   59           IERC223Recipient(recipient).tokenFallback(_msgSender(), amount, data);
>>   60       } else {
     61           _transfer(_msgSender(), recipient, amount);
     62       }
     63       return true;
     64   }
```


---

## IntegerOU / no_anchor - 33

**Endpoint.sol :: newVersion** L149-156, fired=(none)

```solidity
    149     function newVersion(address _newLayerZeroLibraryAddress) external onlyOwner {
    150         require(_newLayerZeroLibraryAddress != address(0x0), "LayerZero: new version cannot be zero address");
>>  152         require(latestVersion < 65535, "LayerZero: can not add new messaging library");
    153         latestVersion++;
    154         libraryLookup[latestVersion] = ILayerZeroMessagingLibrary(_newLayerZeroLibraryAddress);
    155         emit NewLibraryVersionAdded(latestVersion);
    156     }
```

**Issuer.sol :: _issueSynths** L647-675, fired=(none)

```solidity
    647     function _issueSynths(
    648         address from,
    649         uint amount,
    650         bool issueMax
    651     ) internal {
    652         (uint maxIssuable, uint existingDebt, uint totalSystemDebt, bool anyRateIsInvalid) = _remainingIssuableSynths(fr
    653         _requireRatesNotInvalid(anyRateIsInvalid);
    655         if (!issueMax) {
    656             require(amount <= maxIssuable, "Amount too large");
    657         } else {
    658             amount = maxIssuable;
    659         }
    662         _addToDebtRegister(from, amount, existingDebt, totalSystemDebt);
    665         _setLastIssueEvent(from);
    668         synths[sUSD].issue(from, amount);
```

**Issuer.sol :: _burnSynths** L677-701, fired=(none)

```solidity
    677     function _burnSynths(
    678         address debtAccount,
    679         address burnAccount,
    680         uint amount,
    681         uint existingDebt,
    682         uint totalDebtIssued
    683     ) internal returns (uint amountBurnt) {
    688         amountBurnt = existingDebt < amount ? existingDebt : amount;
    691         _removeFromDebtRegister(debtAccount, amountBurnt, existingDebt, totalDebtIssued);
    694         synths[sUSD].burn(burnAccount, amountBurnt);
>>  697         debtCache().updateCachedsUSDDebt(-int(amountBurnt));
```

**vDSGToken.sol :: setMintLimitRatio** L351-357, fired=(none)

```solidity
>>  351     function setMintLimitRatio(uint256 min, uint256 max) public onlyOwner {
>>  352         require(max < 10**18, "bad max");
>>  353         require( (max - min)/10**16 > 0, "bad max - min");
>>  355         _MIN_MINT_RATIO_ = min;
>>  356         _MAX_MINT_RATIO_ = max;
>>  357     }
```

**Meta.sol :: getMinter** L46-50, fired=(none)

```solidity
     46     function getMinter(uint256 _index) public view returns (address) {
>>   48         require(_index <= getMinterLength() - 1, "Token: index out of bounds");
     49         return EnumerableSet.at(_minters, _index);
     50     }
```


---

## TOD / no_anchor - 30

**Synthetix.sol :: exchange** L421-451, fired=(none)

```solidity
    421     function exchange(bytes32 sourceCurrencyKey, uint sourceAmount, bytes32 destinationCurrencyKey, address destinationA
    422         external
    423         optionalProxy
    425         returns (bool)
    426     {
    427         require(sourceCurrencyKey != destinationCurrencyKey, "Must use different synths");
    428         require(sourceAmount > 0, "Zero amount");
    431         gasPriceLimit.validateGasPrice(tx.gasprice);
>>  434         if (protectionCircuit) {
>>  435             return _internalLiquidation(
>>  436                 messageSender,
>>  437                 sourceCurrencyKey,
>>  438                 sourceAmount
>>  439             );
>>  440         } else {
    442             return _internalExchange(
```

**ERC20.sol :: approve** L63-66, fired=(none)

```solidity
>>   63     function approve(address spender, uint amount) public virtual override returns (bool) {
>>   64         _approve(msg.sender, spender, amount);
>>   65         return true;
>>   66     }
```

**Falcons.sol :: FunctionDefinition** L755-766, fired=(none)

```solidity
>>  755     function _transfer(
>>  756         address sender,
>>  757         address recipient,
>>  758         uint256 amount
>>  759     ) internal {
>>  760         require(sender != address(0), 'BEP20: transfer from the zero address');
>>  761         require(recipient != address(0), 'BEP20: transfer to the zero address');
    763         _balances[sender] = _balances[sender].sub(amount, 'BEP20: transfer amount exceeds balance');
    764         _balances[recipient] = _balances[recipient].add(amount);
    765         emit Transfer(sender, recipient, amount);
    766     }
```

**GLONK.sol :: FunctionDefinition** L510-513, fired=(none)

```solidity
>>  510     function approve(address spender, uint256 amount) public override returns (bool) {
>>  511         _approve(_msgSender(), spender, amount);
>>  512         return true;
>>  513     }
```

**TokenInfo.sol :: FunctionDefinition** L464-467, fired=(none)

```solidity
>>  464     function approve(address spender, uint256 amount) public virtual override returns (bool) {
>>  465         _approve(_msgSender(), spender, amount);
>>  466         return true;
>>  467     }
```


---

## TOD / wrong_class - 29

**ImpossibleWrappedToken.sol :: deposit** L66-73, fired=DoS

```solidity
>>   66     function deposit(address dst) public override returns (uint256 transferAmt) {
>>   67         uint256 balance = IERC20(underlying).balanceOf(address(this));
>>   68         transferAmt = balance.sub(underlyingBalance);
>>   69         uint256 wad = transferAmt.mul(ratioNum).div(ratioDenom);
>>   70         _deposit(dst, wad);
>>   71         underlyingBalance = balance;
>>   72         emit Transfer(address(0), dst, wad);
>>   73     }
```

**vault.sol :: FunctionDefinition** L513-548, fired=AccessControl|CallToUnknown|UnusedReturn

```solidity
>>  513     function execute(
>>  514         address token,
>>  515         uint amount,
>>  516         address recipientToken,
>>  517         address exchangeAddress,
>>  518         bytes calldata callData,
>>  519         bytes calldata timestamp,
>>  520         bytes calldata signData
    521     ) external payable nonReentrant {
    523         address verifier = verifySignData(abi.encode(exchangeAddress, callData, timestamp, amount), signData);
    526         migrateBalance(verifier, token);
    527         require(withdrawRequests[verifier][token] >= amount, errorToString(Errors.WITHDRAW_REQUEST_TOKEN_NOT_ENOUGH));
    530         totalDepositedToSCAmount[token] = totalDepositedToSCAmount[token].safeSub(amount);
    531         withdrawRequests[verifier][token] = withdrawRequests[verifier][token].safeSub(amount);
    534         uint ethAmount = msg.value;
```

**StratX2_PCS.sol :: FunctionDefinition** L2253-2273, fired=CallToUnknown|UnusedReturn

```solidity
>> 2253     function _safeSwap(
>> 2254         address _uniRouterAddress,
>> 2255         uint256 _amountIn,
>> 2256         uint256 _slippageFactor,
>> 2257         address[] memory _path,
>> 2258         address _to,
>> 2259         uint256 _deadline
>> 2260     ) internal virtual {
   2261         uint256[] memory amounts =
   2262             IPancakeRouter02(_uniRouterAddress).getAmountsOut(_amountIn, _path);
   2263         uint256 amountOut = amounts[amounts.length.sub(1)];
   2265         IPancakeRouter02(_uniRouterAddress)
   2266             .swapExactTokensForTokensSupportingFeeOnTransferTokens(
   2267             _amountIn,
   2268             amountOut.mul(_slippageFactor).div(1000),
   2269             _path,
   2270             _to,
   2271             _deadline
   2272         );
   2273     }
```

**StratAlpaca.sol :: deposit** L191-205, fired=AccessControl|CallToUnknown|DoS|UnusedReturn

```solidity
>>  191     function deposit(uint256 _wantAmt)
>>  192         external
>>  193         override
>>  194         onlyVault
>>  195         nonReentrantAndUnpaused
>>  196     {
>>  197         IERC20(wantToken).safeTransferFrom(
>>  198             address(msg.sender),
    199             address(this),
    200             _wantAmt
    201         );
    203         alpacaVault.deposit(_wantAmt);
    204         fairLaunch.deposit(address(this), poolId, alpacaVault.balanceOf(address(this)));
    205     }
```

**MixinSignatureValidator.sol :: setSignatureValidatorApproval** L76-92, fired=AccessControl

```solidity
     76     function setSignatureValidatorApproval(
     77         address validatorAddress,
     78         bool approval
     79     )
     80         external
     81         payable
     82         nonReentrant
     83         refundFinalBalance
     84     {
>>   85         address signerAddress = _getCurrentContextAddress();
     86         allowedValidators[signerAddress][validatorAddress] = approval;
     87         emit SignatureValidatorApproval(
     88             signerAddress,
     89             validatorAddress,
     90             approval
     91         );
     92     }
```


---

## DoSGas / wrong_class - 28

**yield.sol :: FunctionDefinition** L639-646, fired=DoS|Timestamp

```solidity
    639     function triggerWithdrawAll() public {
>>  641         for (uint256 i = 0; i < lockBoxStructs.length; ++i) {
>>  642             if (lockBoxStructs[i].releaseTime <= now && lockBoxStructs[i].balance > 0) {
>>  643                 withdraw(i);
>>  644             }
    645         }
    646     }
```

**YieldFarm.sol :: massHarvest** L64-86, fired=AccessControl|IntegerOU|UnusedReturn

```solidity
     64     function massHarvest() external returns (uint){
     65         uint totalDistributedValue;
     66         uint epochId = _getEpochId().sub(1);
     68         if (epochId > NR_OF_EPOCHS) {
     69             epochId = NR_OF_EPOCHS;
     70         }
     73         for (uint128 i = lastEpochIdHarvested[msg.sender] + 1; i <= epochId; i++) {
>>   76             totalDistributedValue += _harvest(i);
     77         }
     79         emit MassHarvest(msg.sender, epochId.sub(lastEpochIdHarvested[msg.sender]), totalDistributedValue);
     81         if (totalDistributedValue > 0) {
     82             _bond.transferFrom(_communityVault, msg.sender, totalDistributedValue);
     83         }
     85         return totalDistributedValue;
```

**YieldFarm.sol :: massHarvest** L64-86, fired=AccessControl|IntegerOU|UnusedReturn

```solidity
     64     function massHarvest() external returns (uint){
     65         uint totalDistributedValue;
     66         uint epochId = _getEpochId().sub(1);
     68         if (epochId > NR_OF_EPOCHS) {
     69             epochId = NR_OF_EPOCHS;
     70         }
>>   73         for (uint128 i = lastEpochIdHarvested[msg.sender] + 1; i <= epochId; i++) {
>>   76             totalDistributedValue += _harvest(i);
>>   77         }
     79         emit MassHarvest(msg.sender, epochId.sub(lastEpochIdHarvested[msg.sender]), totalDistributedValue);
     81         if (totalDistributedValue > 0) {
     82             _bond.transferFrom(_communityVault, msg.sender, totalDistributedValue);
     83         }
     85         return totalDistributedValue;
```

**YieldFarmLP.sol :: massHarvest** L53-75, fired=AccessControl|IntegerOU|UnusedReturn

```solidity
     53     function massHarvest() external returns (uint){
     54         uint totalDistributedValue;
     55         uint epochId = _getEpochId().sub(1);
     57         if (epochId > NR_OF_EPOCHS) {
     58             epochId = NR_OF_EPOCHS;
     59         }
>>   62         for (uint128 i = lastEpochIdHarvested[msg.sender] + 1; i <= epochId; i++) {
>>   65             totalDistributedValue += _harvest(i);
>>   66         }
     68         emit MassHarvest(msg.sender, epochId - lastEpochIdHarvested[msg.sender], totalDistributedValue);
     70         if (totalDistributedValue > 0) {
     71             _bond.transferFrom(_communityVault, msg.sender, totalDistributedValue);
     72         }
     74         return totalDistributedValue;
```

**YieldFarm.sol :: massHarvest** L64-86, fired=AccessControl|IntegerOU|UnusedReturn

```solidity
     64     function massHarvest() external returns (uint){
     65         uint totalDistributedValue;
     66         uint epochId = _getEpochId().sub(1);
     68         if (epochId > NR_OF_EPOCHS) {
     69             epochId = NR_OF_EPOCHS;
     70         }
>>   73         for (uint128 i = lastEpochIdHarvested[msg.sender] + 1; i <= epochId; i++) {
>>   76             totalDistributedValue += _harvest(i);
>>   77         }
     79         emit MassHarvest(msg.sender, epochId.sub(lastEpochIdHarvested[msg.sender]), totalDistributedValue);
     81         if (totalDistributedValue > 0) {
     82             _bond.transferFrom(_communityVault, msg.sender, totalDistributedValue);
     83         }
     85         return totalDistributedValue;
```


---

## UnusedReturn / wrong_class - 24

**ve.sol :: safeTransferFrom** L675-697, fired=AccessControl|CallToUnknown

```solidity
>>  675     function safeTransferFrom(
>>  676         address _from,
>>  677         address _to,
>>  678         uint _tokenId,
>>  679         bytes memory _data
>>  680     ) public {
>>  681         _transferFrom(_from, _to, _tokenId, msg.sender);
    683         if (_isContract(_to)) {
    685             try IERC721Receiver(_to).onERC721Received(msg.sender, _from, _tokenId, _data) returns (bytes4) {} catch (
    686                 bytes memory reason
    687             ) {
    688                 if (reason.length == 0) {
    689                     revert('ERC721: transfer to non ERC721Receiver implementer');
    690                 } else {
    691                     assembly {
    692                         revert(add(32, reason), mload(reason))
    693                     }
    694                 }
    695             }
    696         }
```

**VaultManager.sol :: liquidate** L640-705, fired=DoS|DoSGas|IntegerOU|TOD

```solidity
    640     function liquidate(
    641         uint256[] memory vaultIDs,
    642         uint256[] memory amounts,
    643         address from,
    644         address to,
    645         address who,
    646         bytes memory data
    647     ) public whenNotPaused nonReentrant returns (LiquidatorData memory liqData) {
    648         if (vaultIDs.length != amounts.length || amounts.length == 0) revert IncompatibleLengths();
    650         liqData.oracleValue = oracle.read();
    651         liqData.newInterestAccumulator = _accrue();
    652         emit LiquidatedVaults(vaultIDs);
    653         for (uint256 i = 0; i < vaultIDs.length; i++) {
    654             Vault memory vault = vaultData[vaultIDs[i]];
    656             LiquidationOpportunity memory liqOpp = _checkLiquidation(
    657                 vault,
    658                 msg.sender,
    659                 liqData.oracleValue,
    660                 liqData.newInterestAccumulator
    661             );
```

**TeamsStorageController.sol :: storageGetTeamMemberIndexByAddress** L44-55, fired=DoSGas

```solidity
     44     function storageGetTeamMemberIndexByAddress (address db, uint teamId, address memberAddress) internal view returns(u
     45         uint i = 0;
     46         address addr;
     47         do {
>>   48             addr = StorageInterface(db).getAddress(keccak256(Storage.teams, teamId, i));
     49             if (addr == memberAddress)
     50                 return i;
     51             if (addr == 0x0)
     52                 return 0x0;
     53             ++i;
     54         } while (true);
     55     }
```

**HyksosCyberkongz.sol :: depositErc20** L39-46, fired=AccessControl

```solidity
>>   39     function depositErc20(uint256 _amount) external override {
>>   40         require(_amount >= MIN_DEPOSIT, "Deposit amount too small.");
>>   41         erc20BalanceMap[msg.sender] += _amount;
>>   42         pushDeposit(_amount, msg.sender);
>>   43         totalErc20Balance += _amount;
>>   44         require(erc20.transferFrom(msg.sender, address(this), _amount));
>>   45         emit Erc20Deposit(msg.sender, _amount);
>>   46     }
```

**HyksosCyberkongz.sol :: withdrawErc20** L48-54, fired=AccessControl

```solidity
>>   48     function withdrawErc20(uint256 _amount) external override {
>>   49         require(_amount <= erc20BalanceMap[msg.sender], "Withdrawal amount too big.");
>>   50         totalErc20Balance -= _amount;
>>   51         erc20BalanceMap[msg.sender] -= _amount;
>>   52         require(erc20.transfer(msg.sender, _amount));
>>   53         emit Erc20Withdrawal(msg.sender, _amount);
>>   54     }
```


---

## Reentrancy / no_anchor - 22

**CToken.sol :: _setComptroller** L930-947, fired=(none)

```solidity
>>  930     function _setComptroller(ComptrollerInterface newComptroller) override public returns (uint) {
>>  932         if (msg.sender != admin) {
>>  933             revert SetComptrollerOwnerCheck();
>>  934         }
>>  936         ComptrollerInterface oldComptroller = comptroller;
    938         require(newComptroller.isComptroller(), "marker method returned false");
    941         comptroller = newComptroller;
    944         emit NewComptroller(oldComptroller, newComptroller);
    946         return NO_ERROR;
    947     }
```

**Comptroller.sol :: liquidateBorrowAllowed** L465-501, fired=(none)

```solidity
>>  465     function liquidateBorrowAllowed(
>>  466         address cTokenBorrowed,
>>  467         address cTokenCollateral,
>>  468         address liquidator,
>>  469         address borrower,
>>  470         uint repayAmount) override external returns (uint) {
>>  472         liquidator;
    474         if (!markets[cTokenBorrowed].isListed || !markets[cTokenCollateral].isListed) {
    475             return uint(Error.MARKET_NOT_LISTED);
    476         }
    478         uint borrowBalance = CToken(cTokenBorrowed).borrowBalanceStored(borrower);
    481         if (isDeprecated(CToken(cTokenBorrowed))) {
    482             require(borrowBalance >= repayAmount, "Can not repay more than the total borrow");
    483         } else {
    485             (Error err, , uint shortfall) = getAccountLiquidityInternal(borrower);
    486             if (err != Error.NO_ERROR) {
```

**TokensRelayer.sol :: _relayTokens** L99-117, fired=(none)

```solidity
>>   99     function _relayTokens(
>>  100         IERC677 token,
>>  101         address _receiver,
>>  102         uint256 _value,
>>  103         bytes memory _data
>>  104     ) internal {
    108         require(!lock());
    110         uint256 balanceBefore = token.balanceOf(address(this));
    111         setLock(true);
    112         token.safeTransferFrom(msg.sender, address(this), _value);
    113         setLock(false);
    114         uint256 balanceDiff = token.balanceOf(address(this)).sub(balanceBefore);
    115         require(balanceDiff <= _value);
    116         bridgeSpecificActionsOnTokenTransfer(address(token), msg.sender, _receiver, balanceDiff, _data);
    117     }
```

**MasterChef.sol :: balance** L378-381, fired=(none)

```solidity
>>  378     function balance(uint256 _pid) public view returns (uint256) {
>>  379         PoolInfo storage pool = poolInfo[_pid];
>>  380         return IStrategy(pool.strategy).balanceOf();
>>  381     }
```

**Etherscan-0x9F599410D207f3D2828a8712e5e543AC2E040382.sol :: FunctionDefinition** L373-394, fired=(none)

```solidity
>>  373   function setUpgradeAgent(address agent) external {
>>  375       if(!canUpgrade()) {
>>  377         throw;
>>  378       }
>>  380       if (agent == 0x0) throw;
    382       if (msg.sender != upgradeMaster) throw;
    384       if (getUpgradeState() == UpgradeState.Upgrading) throw;
    386       upgradeAgent = UpgradeAgent(agent);
    389       if(!upgradeAgent.isUpgradeAgent()) throw;
    391       if (upgradeAgent.originalSupply() != totalSupply) throw;
    393       UpgradeAgentSet(upgradeAgent);
    394   }
```


---

## IntegerOU / wrong_class - 20

**Vesting.sol :: updateScore** L139-200, fired=AccessControl|CallToUnknown|DoSGas|Reentrancy|Timestamp

```solidity
    139     function updateScore(uint8 _newScore)
    140         external
    141         onlyOracle
    142         isInitialized
    143         notFinalized
    144     {
    145         require(_newScore <= 100, "invalid score value");
    146         require(
    147             _currentTime().sub(initializedAt) > EPOCH_SIZE,
    148             "scoring epoch 1 still not finished"
    149         );
    151         uint256 timeFromLastEpoch = _currentTime().sub(initializedAt).mod(
    152             EPOCH_SIZE
    153         );
    155         require(
    156             timeFromLastEpoch > 0 && timeFromLastEpoch <= 1 days,
    157             "scoring epoch still not finished"
    158         );
    160         require(
```

**SwapsUser.sol :: _swapsCall_internal** L156-178, fired=CallToUnknown

```solidity
>>  156     function _swapsCall_internal(
>>  157         address[5] memory addrs,
>>  158         uint256[3] memory vals)
>>  159         internal
>>  160         returns (uint256 destTokenAmountReceived, uint256 sourceTokenAmountUsed)
>>  161     {
>>  162         bytes memory data = abi.encodeWithSelector(
>>  163             ISwapsImpl(swapsImpl).dexSwap.selector,
    164             addrs[0],
    165             addrs[1],
    166             addrs[2],
    167             addrs[3],
    168             vals[0],
    169             vals[1],
    170             vals[2]
    171         );
    173         bool success;
    174         (success, data) = swapsImpl.delegatecall(data);
    175         require(success, "swap failed");
    177         (destTokenAmountReceived, sourceTokenAmountUsed) = abi.decode(data, (uint256, uint256));
```

**BaseRewards.sol :: notifyRewardAmount** L85-103, fired=TOD|Timestamp

```solidity
     85     function notifyRewardAmount(uint i, uint256 reward) external onlyRewardDistribution(i) updateReward(address(0)) {
     86         TokenRewards storage tr = tokenRewards[i];
     87         uint256 duration = tr.duration;
     89         if (block.timestamp >= tr.periodFinish) {
     90             tr.rewardRate = reward.div(duration);
     91         } else {
     92             uint256 remaining = tr.periodFinish.sub(block.timestamp);
     93             uint256 leftover = remaining.mul(tr.rewardRate);
     94             tr.rewardRate = reward.add(leftover).div(duration);
     95         }
     97         uint balance = tr.gift.balanceOf(address(this));
>>   98         require(tr.rewardRate <= balance.div(duration), "Reward is too big");
    100         tr.lastUpdateTime = block.timestamp;
    101         tr.periodFinish = block.timestamp.add(duration);
    102         emit RewardAdded(reward);
    103     }
```

**Distribution.sol :: notifyRewardAmount** L124-141, fired=Timestamp

```solidity
    124     function notifyRewardAmount(uint256 reward)
    125         external
    126         override
    127         onlyRewardDistribution
    128         updateReward(address(0))
    129     {
    130         if (now >= periodFinish) {
    131             rewardRate = reward.div(DURATION);
    132         } else {
    133             uint256 remaining = periodFinish.sub(now);
    134             uint256 leftover = remaining.mul(rewardRate);
    135             rewardRate = reward.add(leftover).div(DURATION);
    136         }
    137         lastUpdateTime = now;
>>  139         periodFinish = now.add(DURATION);
    140         emit RewardAdded(reward);
    141     }
```

**MasterChefGoblinConfig.sol :: isStable** L52-72, fired=CallToUnknown|Timestamp

```solidity
     52     function isStable(address goblin) public view returns (bool) {
     53         IUniswapV2Pair lp = IMasterChefGoblin(goblin).lpToken();
     54         address token0 = lp.token0();
     55         address token1 = lp.token1();
     57         (uint256 r0, uint256 r1,) = lp.getReserves();
     58         uint256 t0bal = token0.balanceOf(address(lp));
     59         uint256 t1bal = token1.balanceOf(address(lp));
     60         require(t0bal.mul(100) <= r0.mul(101), "bad t0 balance");
     61         require(t1bal.mul(100) <= r1.mul(101), "bad t1 balance");
     63         (uint256 price, uint256 lastUpdate) = oracle.getPrice(token0, token1);
     64         require(lastUpdate >= now - 7 days, "price too stale");
     65         uint256 lpPrice = r1.mul(1e18).div(r0);
     66         uint256 maxPriceDiff = goblins[goblin].maxPriceDiff;
>>   68         require(lpPrice <= price.mul(maxPriceDiff).div(10000), "price too high");
>>   69         require(lpPrice >= price.mul(10000).div(maxPriceDiff), "price too low");
     71         return true;
     72     }
```


---

## DoS / wrong_class - 17

**VEReward.sol :: getBlockByTime** L119-143, fired=IntegerOU

```solidity
>>  119     function getBlockByTime(uint _time) public view returns (uint) {
>>  121         uint _min = 0;
>>  122         uint _max = point_history.length - 1;
>>  123         for (uint i = 0; i < 128; ++i) {
>>  125             if (_min >= _max) {
>>  126                 break;
    127             }
    128             uint _mid = (_min + _max + 1) / 2;
    129             if (point_history[_mid].ts <= _time) {
    130                 _min = _mid;
    131             } else {
    132                 _max = _mid - 1;
    133             }
    134         }
    136         Point memory point0 = point_history[_min];
    137         Point memory point1 = point_history[_min + 1];
    139         uint block_slope;
    140         block_slope = (BlockMultiplier * (point1.blk - point0.blk)) / (point1.ts - point0.ts);
```

**wildfire.sol :: FunctionDefinition** L806-818, fired=DoSGas

```solidity
    806     function includeInReward(address account) external onlyOwner() {
    807         require(_isExcluded[account], "Account is already excluded");
>>  809         for (uint256 i = 0; i < _excluded.length; i++) {
>>  810             if (_excluded[i] == account) {
>>  811                 _excluded[i] = _excluded[_excluded.length - 1];
>>  812                 _tOwned[account] = 0;
>>  813                 _isExcluded[account] = false;
>>  814                 _excluded.pop();
>>  815                 break;
>>  816             }
    817         }
    818     }
```

**wildfire.sol :: FunctionDefinition** L894-905, fired=DoSGas

```solidity
    894     function _getCurrentSupply() private view returns(uint256, uint256) {
    895         uint256 rSupply = _rTotal;
    896         uint256 tSupply = _tTotal;
>>  898         for (uint256 i = 0; i < _excluded.length; i++) {
>>  899             if (_rOwned[_excluded[i]] > rSupply || _tOwned[_excluded[i]] > tSupply) return (_rTotal, _tTotal);
>>  900             rSupply = rSupply.sub(_rOwned[_excluded[i]]);
>>  901             tSupply = tSupply.sub(_tOwned[_excluded[i]]);
>>  902         }
    903         if (rSupply < _rTotal.div(_tTotal)) return (_rTotal, _tTotal);
    904         return (rSupply, tSupply);
    905     }
```

**Admin.sol :: FunctionDefinition** L43-68, fired=DoSGas

```solidity
>>   43     function removeAdmin(
>>   44         address _adminAddress
>>   45     )
>>   46     external
>>   47     onlyAdmin
>>   48     {
>>   50         require(isAdmin[_adminAddress] == true);
     52         uint i = 0;
     54         while(admins[i] != _adminAddress) {
     55             if(i == admins.length) {
     56                 revert("Passed admin address does not exist");
     57             }
     58             i++;
     59         }
     62         admins[i] = admins[admins.length-1];
     64         isAdmin[_adminAddress] = false;
```

**AvalaunchSale.sol :: postponeSale** L288-302, fired=DoSGas|Timestamp

```solidity
    288     function postponeSale(
    289         uint256 timeToShift
    290     )
    291     external
    292     onlyAdmin
    293     {
>>  294         require(block.timestamp < roundIdToRound[roundIds[0]].startTime, "1st round already started.");
    297         for(uint i = 0; i < roundIds.length; i++) {
    298             Round storage round = roundIdToRound[roundIds[i]];
    300             round.startTime = round.startTime.add(timeToShift);
    301         }
    302     }
```


---

## DoSGas / no_anchor - 16

**HyksosBase.sol :: distributeRewards** L32-34, fired=(none)

```solidity
>>   32     function distributeRewards(uint256 _id, uint256 _reward, uint256 _nftWorkValue) internal {
>>   33             withdrawNftAndRewardCaller(_id, _reward, _nftWorkValue);
>>   34     }
```

**EpochVotingPowerStrategy.sol :: handleWithdrawal** L101-112, fired=(none)

```solidity
>>  101   function handleWithdrawal(
>>  102     address user,
>>  103     uint256
>>  104   ) external override onlyStaking {
>>  105     uint256 currentEpoch = getCurrentEpochNumber();
>>  106     (uint256 stake, uint256 dStake, address representative) = staking.getStakerData(
>>  107       user,
>>  108       currentEpoch
    109     );
    110     uint256 votingPower = representative == user ? stake.add(dStake) : dStake;
    111     governance.handleVotingPowerChanged(user, votingPower, epochProposals[currentEpoch]);
    112   }
```

**TokenVesting.sol :: getAllVestingScheduleForHolder** L286-302, fired=(none)

```solidity
>>  286     function getAllVestingScheduleForHolder(address holder)
>>  287         public
>>  288         view
>>  289         returns (VestingSchedule[] memory)
>>  290     {
>>  291         uint256 holderTotalCounts = holdersVestingCount[holder];
>>  292         VestingSchedule[] memory holderVestingSchedules = new VestingSchedule[](
>>  293             holderTotalCounts
    294         );
    296         for (uint256 i = 0; i < holderTotalCounts; i++) {
    297             holderVestingSchedules[i] = getVestingSchedule(
    298                 _computeVestingScheduleIdForAddressAndIndex(holder, i)
    299             );
    300         }
    301         return holderVestingSchedules;
    302     }
```

**PolkaBridgeFarm.sol :: massUpdatePools** L182-188, fired=(none)

```solidity
    182     function massUpdatePools() public {
    183         uint256 length = poolInfo.length;
>>  185         for (uint256 pid = 0; pid < length; ++pid) {
    186             updatePool(pid);
    187         }
    188     }
```

**STCERC20.sol :: batchTransfer** L16-22, fired=(none)

```solidity
     16     function batchTransfer(address[] calldata destinations, uint256[] calldata amounts) public {
     17         uint256 n = destinations.length;
     18         address sender = _msgSender();
     19         require(n == amounts.length, "STCERC20: Invalid BatchTransfer");
>>   20         for(uint256 i = 0; i < n; i++)
>>   21             _transfer(sender, destinations[i], amounts[i]);
     22     }
```


---

## AccessControl / no_anchor - 12

**Etherscan-0x4e15361fd6b4bb609fa63c81a2be19d873717870.sol :: FunctionDefinition** L166-172, fired=(none)

```solidity
>>  166     function transfer(address _to, uint _amount) public returns (bool) {
>>  167         require(_to != 0x0);
>>  168         balances[msg.sender] = balances[msg.sender].sub(_amount);
>>  169         balances[_to] = balances[_to].add(_amount);
>>  170         emit Transfer(msg.sender, _to, _amount);
>>  171         return true;
>>  172     }
```

**BSCSCAN-2ae9952c1038dA3DafebA026B96053F24CBc03b3.sol :: FunctionDefinition** L454-457, fired=(none)

```solidity
>>  454     function transfer(address recipient, uint256 amount) public virtual override returns (bool) {
>>  455         _transfer(_msgSender(), recipient, amount);
>>  456         return true;
>>  457     }
```

**BorrowerOperations.sol :: closeTrove** L321-351, fired=(none)

```solidity
>>  321     function closeTrove() external override {
>>  322         ITroveManager troveManagerCached = troveManager;
>>  323         IActivePool activePoolCached = activePool;
>>  324         ILUSDToken lusdTokenCached = lusdToken;
>>  326         _requireTroveisActive(troveManagerCached, msg.sender);
>>  327         uint price = priceFeed.fetchPrice();
>>  328         _requireNotInRecoveryMode(price);
    330         troveManagerCached.applyPendingRewards(msg.sender);
    332         uint coll = troveManagerCached.getTroveColl(msg.sender);
    333         uint debt = troveManagerCached.getTroveDebt(msg.sender);
    335         _requireSufficientLUSDBalance(lusdTokenCached, msg.sender, debt.sub(LUSD_GAS_COMPENSATION));
    337         uint newTCR = _getNewTCRFromTroveChange(coll, false, debt, false, price);
    338         _requireNewTCRisAboveCCR(newTCR);
    340         troveManagerCached.removeStake(msg.sender);
    341         troveManagerCached.closeTrove(msg.sender);
```

**ERC20.sol :: FunctionDefinition** L60-66, fired=(none)

```solidity
>>   60     function transfer(address to, uint value) public override returns(bool) {
>>   61         require(balances[msg.sender] >= value);
>>   62         balances[msg.sender] = balances[msg.sender].sub(value);
>>   63         balances[to] = balances[to].add(value);
>>   64         emit Transfer(msg.sender, to, value);
>>   65         return true;
>>   66     }
```

**ERC20.sol :: FunctionDefinition** L60-66, fired=(none)

```solidity
>>   60     function transfer(address to, uint value) public override returns(bool) {
>>   61         require(balances[msg.sender] >= value);
>>   62         balances[msg.sender] = balances[msg.sender].sub(value);
>>   63         balances[to] = balances[to].add(value);
>>   64         emit Transfer(msg.sender, to, value);
>>   65         return true;
>>   66     }
```


---

## AccessControl / wrong_class - 11

**claimToken.sol :: burn** L131-140, fired=IntegerOU

```solidity
>>  131     function burn( uint256 tokens) external  {
>>  132         uint256 accountBalance = balances[msg.sender];
>>  133         require(
>>  134             accountBalance >= tokens,
>>  135             "claimToken: Burn amount exceeds Balance"
>>  136         );
>>  137         balances[msg.sender] = accountBalance - tokens;
>>  138         _totalSupply = _totalSupply - tokens;
    139         emit Transfer(msg.sender, address(0), tokens);
    140     }
```

**claimToken.sol :: mint** L144-156, fired=IntegerOU

```solidity
>>  144     function mint(address account, uint256 tokens) external onlyAdmin {
>>  145         require(
>>  146             account != address(0),
>>  147             "claimToken: Mint from a zero address"
>>  148         );
>>  149         require(
>>  150             _totalSupply + tokens <= maxCap,
>>  151             "claimToken Max supply reached, 1 Billion tokens minted."
    152         );
    153         balances[account] = balances[account] + tokens;
    154         _totalSupply = _totalSupply + tokens;
    155         emit Transfer(address(0), account, tokens);
    156     }
```

**UniswapV3.sol :: exactInput** L93-138, fired=DoS

```solidity
     93     function exactInput(ExactInputParams calldata params)
     94         external
     95         payable
     96         override
     97         returns (uint256 amountOut)
     98     {
    100         address creditAccount = creditManager.getCreditAccountOrRevert(
    101             msg.sender
    102         );
>>  105         (address tokenIn, address tokenOut) = _extractTokens(params.path);
    107         creditManager.provideCreditAccountAllowance(
    108             creditAccount,
    109             swapContract,
    110             tokenIn
    111         );
    113         ExactInputParams memory paramsUpdate = params;
    114         paramsUpdate.recipient = creditAccount;
```

**UniswapV3.sol :: exactOutput** L195-248, fired=DoS

```solidity
    195     function exactOutput(ExactOutputParams calldata params)
    196         external
    197         payable
    198         override
    199         returns (uint256 amountIn)
    200     {
    201         address creditAccount = creditManager.getCreditAccountOrRevert(
    202             msg.sender
    203         );
>>  206         (address tokenOut, address tokenIn) = _extractTokens(params.path);
    208         console.log(tokenIn);
    209         console.log(tokenOut);
    212         creditManager.provideCreditAccountAllowance(
    213             creditAccount,
    214             swapContract,
    215             tokenIn
    216         );
```

**CreditManager.sol :: _convertAllAssetsToUnderlying** L809-850, fired=DoSGas|IntegerOU|Timestamp|UnusedReturn

```solidity
    809     function _convertAllAssetsToUnderlying(
    810         address creditAccount,
    811         DataTypes.Exchange[] calldata paths
    812     ) internal {
    813         uint256 tokenMask;
    814         uint256 enabledTokens = creditFilter.enabledTokens(creditAccount);
    816         for (uint256 i = 1; i < creditFilter.allowedTokensCount(); i++) {
    817             tokenMask = 1 << i;
    818             if (enabledTokens & tokenMask > 0) {
    819                 (address tokenAddr, uint256 amount, , ) = creditFilter
    820                 .getCreditAccountTokenById(creditAccount, i);
    822                 if (amount > 0) {
    823                     _provideCreditAccountAllowance(
    824                         creditAccount,
    825                         defaultSwapContract,
    826                         tokenAddr
    827                     );
    830                     address[] memory currentPath = paths[i].path;
```


---

## UnusedReturn / no_anchor - 9

**ECOPToken.sol :: FunctionDefinition** L196-210, fired=(none)

```solidity
>>  196   function pwr(uint256 x, uint256 y)
>>  197   internal
>>  198   pure
>>  199   returns(uint256) {
>>  200     if (x == 0)
>>  201       return (0);
>>  202     else if (y == 0)
>>  203       return (1);
    204     else {
    205       uint256 z = x;
    206       for (uint256 i = 1; i < y; i++)
    207         z = mul(z, x);
    208       return (z);
    209     }
    210   }
```

**FarmBossV1.sol :: govExecute** L218-222, fired=(none)

```solidity
    218 	function govExecute(address payable _target, uint256 _value, bytes calldata _data) external returns (bool, bytes memory
    219 		require(msg.sender == governance, "FARMBOSSV1: !governance");
>>  221 		return _execute(_target, _value, _data);
    222 	}
```

**HyksosCyberkongz.sol :: payErc20** L35-37, fired=(none)

```solidity
>>   35     function payErc20(address _receiver, uint256 _amount) internal override {
>>   36         require(erc20.transfer(_receiver, _amount));
>>   37     }
```

**Etherscan-0x98a56c7b03eedb7acc46308611561622e51ec13a.sol :: FunctionDefinition** L104-104, fired=(none)

```solidity
>>  104     function allowance(address owner, address spender) external view returns (uint256);
```

**ChainlinkPriceFeed.sol :: _getLatestRoundData** L85-102, fired=(none)

```solidity
     85     function _getLatestRoundData()
     86         private
     87         view
     88         returns (
     89             uint80,
     90             uint256 finalPrice,
     91             uint256
     92         )
     93     {
     94         (uint80 round, int256 latestPrice, , uint256 latestTimestamp, ) = _aggregator.latestRoundData();
     95         finalPrice = uint256(latestPrice);
>>   97         if (latestPrice < 0) {
>>   98             _requireEnoughHistory(round);
>>   99             (round, finalPrice, latestTimestamp) = _getRoundData(round - 1);
>>  100         }
    101         return (round, finalPrice, latestTimestamp);
    102     }
```


---

## Timestamp / wrong_class - 9

**GreenHouse.sol :: _maybeDistributeMonthlyRewardPool** L380-389, fired=IntegerOU

```solidity
    380     function _maybeDistributeMonthlyRewardPool() internal {
    381         if (monthlyRewardPoolCountdown() == 0 && monthlyRewardPool != 0) {
    382             uint256 amountToDistribute = (monthlyRewardPool * MONTHLY_POOL_DISTRIBUTE_ALL_USERS_PERCENT) / 100;
    383             _rewardAllUsersStaked(amountToDistribute);
    385             _monthlyPoolLastDistributedAt = block.timestamp;
>>  386             monthlyRewardPool -= amountToDistribute;
    387             emit MonthlyRewardPoolDistributed(amountToDistribute);
    388         }
    389     }
```

**GreenHouse.sol :: _maybeDistributeBonusRewardPool** L391-417, fired=DoS|IntegerOU

```solidity
    391     function _maybeDistributeBonusRewardPool() internal {
    392         if (bonusRewardPoolCountdown() == 0 && bonusRewardPool != 0) {
    393             uint256 amountToDistributeAllUsers = (bonusRewardPool * BONUS_POOL_DISTRIBUTE_ALL_USERS_PERCENT) / 100;
    394             _rewardAllUsersStaked(amountToDistributeAllUsers);
    396             uint256 leaderboardUsersCount = _bonusPoolLeaderboardUsersCount();
    397             uint256 amountToDistributeLeaderboard = (bonusRewardPool * BONUS_POOL_DISTRIBUTE_LEADERBOARD_PERCENT) / 100;
    398             _bonusPoolTimer = BONUS_POOL_TIMER_INITIAL;
>>  400             _bonusPoolLastDistributedAt = block.timestamp;
    401             bonusRewardPool -= amountToDistributeAllUsers + amountToDistributeLeaderboard;
    403             if (leaderboardUsersCount != 0) {
    404                 uint256 amountToDistributePerLeader = amountToDistributeLeaderboard / leaderboardUsersCount;
    406                 if (amountToDistributePerLeader > 0)
    407                     for (uint256 i = _bonusPoolLeaderboardFirst; i <= _bonusPoolLeaderboardLast; ++i) {
    408                         require(
    409                             trustedToken.transfer(_bonusPoolLeaderboard[i], amountToDistributePerLeader),
    410                             "GreenHouse: bonus transfer"
    411                         );
    412                     }
```

**Staking.sol :: endPool** L128-138, fired=AccessControl|IntegerOU

```solidity
    128     function endPool()
    129         external
    130         onlyRole(DEFAULT_ADMIN_ROLE)
    131         startedAndNotEnded
    132     {
>>  134         poolEndTime = block.timestamp;
    135         uint256 toTransfer = QUACK.balanceOf(address(this)) -
    136             (totalStaked + feesCollected);
    137         if (toTransfer > 0) QUACK.safeTransfer(_msgSender(), toTransfer);
    138     }
```

**Staking.sol :: deposit** L140-177, fired=AccessControl|Reentrancy

```solidity
    140     function deposit(uint256 amount, uint256 lockUp)
    141         external
    142         startedAndNotEnded
    143         nonReentrant
    144     {
    145         require(amount > 0, "Cannot stake zero");
    146         require(lockUp < 4, "Incorrect lockUp");
    148         address user = _msgSender();
    150         UserInfo storage stake = stakeInfo[user];
    152         uint256 toTransfer = _allRewars(user);
    154         if (toTransfer > 0) {
    155             require(
    156                 QUACK.balanceOf(address(this)) -
    157                     (totalStaked + feesCollected) >=
    158                     toTransfer,
    159                 "Not enough token for reward"
    160             );
    161             QUACK.safeTransfer(user, toTransfer);
```

**Staking.sol :: _checkpoint** L570-639, fired=CallToUnknown|DoS|IntegerOU|UnusedReturn

```solidity
    570     function _checkpoint(
    571         address _owner,
    572         address _talent,
    573         RewardAction _action
    574     ) private updatesAdjustedShares(_owner, _talent) {
    575         StakeData storage stake = stakes[_owner][_talent];
    577         _updateS();
    580         address talentAddress = ITalentToken(_talent).talent();
    589         uint256 maxS = (maxSForTalent[_talent] > 0) ? maxSForTalent[_talent] : S;
    591         (uint256 stakerRewards, uint256 talentRewards) = calculateReward(
```


---

## CallToUnknown / no_anchor - 5

**ve.sol :: ownerOf** L491-493, fired=(none)

```solidity
>>  491     function ownerOf(uint _tokenId) public view returns (address) {
>>  492         return idToOwner[_tokenId];
>>  493     }
```

**DerivativeSpecification.sol :: ?** L115-142, fired=(none)

```solidity
    115     constructor(
    116         address _author,
    117         string memory _name,
    118         string memory _symbol,
    119         bytes32[] memory _oracleSymbols,
    120         bytes32[] memory _oracleIteratorSymbols,
    121         bytes32 _collateralTokenSymbol,
    122         bytes32 _collateralSplitSymbol,
    123         uint256 _livePeriod,
    124         uint256 _primaryNominalValue,
    125         uint256 _complementNominalValue,
    126         uint256 _authorFee,
    127         string memory _baseURI
    128     ) public {
>>  130         author_ = _author;
    131         name_ = _name;
    132         symbol_ = _symbol;
    133         oracleSymbols_ = _oracleSymbols;
    134         oracleIteratorSymbols_ = _oracleIteratorSymbols;
    135         collateralTokenSymbol_ = _collateralTokenSymbol;
    136         collateralSplitSymbol_ = _collateralSplitSymbol;
```

**VaultBaseUpgradeable.sol :: _execute** L93-116, fired=(none)

```solidity
     93   function _execute(address _target, bytes memory _data)
     94     internal
     95     whenNotPaused
     96     returns (bytes memory response)
     97   {
     99     assembly {
>>  101       let succeeded := delegatecall(sub(gas(), 5000), _target, add(_data, 0x20), mload(_data), 0, 0)
    102       let size := returndatasize()
    104       response := mload(0x40)
    105       mstore(0x40, add(response, and(add(add(size, 0x20), 0x1f), not(0x1f))))
    106       mstore(response, size)
    107       returndatacopy(add(response, 0x20), 0, size)
    109       switch iszero(succeeded)
    110       case 1 {
    112         revert(add(response, 0x20), size)
    113       }
    114     }
```

**RocketMinipool.sol :: ?** L103-109, fired=(none)

```solidity
>>  103     fallback(bytes calldata _input) external payable returns (bytes memory) {
>>  105         address delegateContract = useLatestDelegate ? getContractAddress("rocketMinipoolDelegate") : rocketMinipoolDele
>>  106         (bool success, bytes memory data) = delegateContract.delegatecall(_input);
>>  107         if (!success) { revert(getRevertMessage(data)); }
>>  108         return data;
>>  109     }
```

**Ladle.sol :: addModule** L145-151, fired=(none)

```solidity
>>  145     function addModule(address module, bool set)
>>  146         external
>>  147         auth
>>  148     {
>>  149         modules[module] = set;
>>  150         emit ModuleAdded(module, set);
>>  151     }
```


---

## Timestamp / no_anchor - 4

**GreenHouse.sol :: AttemptToDistrubuteBonusPools** L93-103, fired=(none)

```solidity
     93     modifier AttemptToDistrubuteBonusPools() {
     94         if(_bonusPoolLastDistributedAt == 0 && _monthlyPoolLastDistributedAt== 0){
>>   96             _bonusPoolLastDistributedAt = block.timestamp;
>>   98             _monthlyPoolLastDistributedAt = block.timestamp;
     99         }
    100         _maybeDistributeMonthlyRewardPool();
    101         _maybeDistributeBonusRewardPool();
    102         _;
    103     }
```

**Staking.sol :: startPool** L123-126, fired=(none)

```solidity
    123     function startPool() external onlyRole(DEFAULT_ADMIN_ROLE) {
    124         require(poolStartTime == 0, "Already started");
>>  125         poolStartTime = block.timestamp;
    126     }
```

**PaymentStartStandardExit.sol :: setupStartStandardExitData** L111-159, fired=(none)

```solidity
    111     function setupStartStandardExitData(
    112         Controller memory controller,
    113         PaymentStandardExitRouterArgs.StartStandardExitArgs memory args
    114     )
    115         private
    116         view
    117         returns (StartStandardExitData memory)
    118     {
    119         UtxoPosLib.UtxoPos memory utxoPos = UtxoPosLib.UtxoPos(args.utxoPos);
    120         PaymentTransactionModel.Transaction memory outputTx = PaymentTransactionModel.decode(args.rlpOutputTx);
    121         PaymentOutputModel.Output memory output = outputTx.outputs[utxoPos.outputIndex()];
    122         bool isTxDeposit = controller.isDeposit.test(utxoPos.blockNum());
    123         uint160 exitId = ExitId.getStandardExitId(isTxDeposit, args.rlpOutputTx, utxoPos);
    125         (, uint256 blockTimestamp) = controller.framework.blocks(utxoPos.blockNum());
    127         OutputGuardModel.Data memory outputGuardData = OutputGuardModel.Data({
    128             guard: output.outputGuard,
    129             preimage: args.outputGuardPreimage
    130         });
    132         IOutputGuardHandler outputGuardHandler = controller.outputGuardHandlerRegistry.outputGuardHandlers(output.output
```

**GovernorAlpha.sol :: FunctionDefinition** L24-24, fired=(none)

```solidity
>>   24     function votingPeriod() public pure returns (uint) { return 17280; }
```


---

## DoS / no_anchor - 2

**AkropolisToken.sol :: approve** L40-43, fired=(none)

```solidity
     40     function approve(address _spender, uint256 _value)
     41     public whenNotPaused  whenUnlocked returns (bool) {
>>   42         return super.approve(_spender, _value);
     43     }
```

**LUSDToken.sol :: _requireValidRecipient** L212-224, fired=(none)

```solidity
>>  212     function _requireValidRecipient(address _recipient) internal view {
>>  213         require(
>>  214             _recipient != address(0) &&
>>  215             _recipient != address(this),
>>  216             "LUSD: Cannot transfer tokens directly to the LUSD token contract or the zero address"
>>  217         );
>>  218         require(
>>  219             _recipient != stabilityPoolAddress &&
    220             _recipient != troveManagerAddress &&
    221             _recipient != borrowerOperationsAddress,
    222             "LUSD: Cannot transfer tokens directly to the StabilityPool, TroveManager or BorrowerOps"
    223         );
    224     }
```

