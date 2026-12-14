import os, sys, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); os.environ['RULES_ACC_V13'] = '1'
import acc_v13 as A
SRC = '''pragma solidity ^0.8.0;
contract Pair { address public owner; address public lib; mapping(address=>uint) public stakes; IERC20 token;
 modifier onlyOwner() { require(msg.sender == owner); _; }
 function _transferFeesSupportingTaxTokens(address token, uint256 amount) public returns (uint256) { IERC20(token).transfer(feeTo, amount); return amount; }
 function _internalOk(uint a) internal { x = a; }
 function _guardedUnderscore(uint a) public onlyOwner { x = a; }
 function setProxySync(address _addr) external { require(_addr != address(0)); lib = _addr; }
 function reserveSync(uint a) public { require(msg.sender == lib); x = a; }
 function setLibOwner(address _addr) external onlyOwner { lib = _addr; }
 function swapTokenU(uint256 amount, address _target) public { router.swapExactTokensForTokens(amount, 0, path, _target, block.timestamp); }
 function withdraw(uint amount) public { stakes[msg.sender] -= amount; token.transfer(msg.sender, amount); }
 function payTo(address _to, uint amount) public onlyOwner { token.transfer(_to, amount); }
 function migrateStake(address oldStaking, uint256 amount) external { StaxLPStaking(oldStaking).migrateWithdraw(msg.sender, amount); _applyStake(msg.sender, amount); }
 function depositToken(IERC20 t, uint256 amount) external { t.transferFrom(msg.sender, address(this), amount); stakes[msg.sender] += amount; }
}'''
C = [('_transferFeesSupportingTaxTokens', {'ACC_V13_UNDERSCORE_PUBLIC', 'ACC_V13_PAYOUT_TO_ARG'} - {'ACC_V13_PAYOUT_TO_ARG'}),
     ('_internalOk', set()), ('_guardedUnderscore', set()), ('setProxySync', {'ACC_V13_GUARDVAR_SETTER'}), ('setLibOwner', set()),
     ('swapTokenU', {'ACC_V13_PAYOUT_TO_ARG'}), ('withdraw', set()), ('payTo', set()),
     ('migrateStake', {'ACC_V13_CREDIT_FROM_ARG_CALL'}), ('depositToken', set())]
bad = 0
for n, want in C:
    b = re.search(r'function ' + n + r'\(.*?\n', SRC).group(0)
    got = A.fires(b, SRC)
    if got != want: bad += 1; print('FAIL', n, 'want', want, 'got', got)
print('%d/%d' % (len(C) - bad, len(C)))
