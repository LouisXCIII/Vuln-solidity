import sys
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11')
import acc_v12 as A

CASES=[
 (True,'MESH.transferProxy  (CVE-2018-10376, sec-bit A12)','''
function transferProxy(address _from, address _to, uint256 _value, uint256 _feeMesh,
    uint8 _v,bytes32 _r, bytes32 _s) public transferAllowed(_from) returns (bool){
    bytes32 h = keccak256(_from,_to,_value,_feeMesh,nonces[_from],name);
    if(_from != ecrecover(h,_v,_r,_s)) revert();
    balances[_from] -= _value; return true;
}'''),
 (True,'MESH.approveProxy  (sec-bit A13)','''
function approveProxy(address _from, address _spender, uint256 _value,
    uint8 _v,bytes32 _r, bytes32 _s) public returns (bool success) {
    bytes32 hash = keccak256(_from,_spender,_value,nonces[_from],name);
    if(_from != ecrecover(hash,_v,_r,_s)) revert();
    allowed[_from][_spender] = _value; return true;
}'''),
 (True,'ShortOrder.nonActivationWithdrawal  (param array, nested call, no guard)','''
function nonActivationWithdrawal(address[2] tokenUser,uint[8] m,uint8 v,bytes32[2] rs) external {
    require(ecrecover(keccak256("x",keccak256(tokenUser[0])),v,rs[0],rs[1]) == tokenUser[1]);
    msg.sender.transfer(1);
}'''),
 (False,'ShortOrder.claimDonations  - same shape, onlyAdmin','''
function claimDonations(address[2] tokenUser,uint[8] m,uint8 v,bytes32[2] rs) external onlyAdmin {
    require(ecrecover(keccak256("x",keccak256(tokenUser[0])),v,rs[0],rs[1]) == tokenUser[1]);
    admin.transfer(1);
}'''),
 (False,'TokenMarket.investWithSignedAddress  - compared to STORAGE signerAddress','''
function investWithSignedAddress(address addr, uint128 customerId, uint8 v, bytes32 r, bytes32 s) public payable {
    bytes32 hash = sha256(addr);
    if (ecrecover(hash, v, r, s) != signerAddress) throw;
    investInternal(addr, customerId);
}'''),
 (False,'explicit parameter zero rejection','''
function transferProxy(address _from, address _to, uint256 _value, uint8 _v, bytes32 _r, bytes32 _s) public returns (bool) {
    require(_from != address(0));
    if(_from != ecrecover(keccak256(_from,_to,_value),_v,_r,_s)) revert();
    balances[_from] -= _value; return true;
}'''),
 (False,'two-step local, recovered value rejected when zero','''
function permitLike(address owner, uint8 v, bytes32 r, bytes32 s) external {
    address rec = ecrecover(keccak256(owner), v, r, s);
    require(rec != address(0));
    require(rec == owner);
    nonces[owner] += 1;
}'''),
 (True,'two-step local, nothing rejected','''
function permitLike(address owner, uint8 v, bytes32 r, bytes32 s) external {
    address rec = ecrecover(keccak256(owner), v, r, s);
    require(rec == owner);
    nonces[owner] += 1;
}'''),
 (False,'no ecrecover at all','''
function transferFrom(address _from, address _to, uint _v) public returns (bool) {
    balances[_from] -= _v; return true;
}'''),
 (False,'internal helper - not reachable by a caller','''
function _verify(address signer, uint8 v, bytes32 r, bytes32 s) internal view returns (bool) {
    return signer == ecrecover(keccak256("x"), v, r, s);
}'''),
 (False,'OpenZeppelin ECDSA.recover - reverts on zero, no raw ecrecover','''
function permit(address owner, uint8 v, bytes32 r, bytes32 s) external {
    address rec = ECDSA.recover(keccak256(owner), v, r, s);
    require(rec == owner);
    nonces[owner] += 1;
}'''),
]

def main():
    bad = 0
    for exp, name, body in CASES:
        got = 'ACC_V12_ECRECOVER_ZERO' in A.fires(body)
        bad += (got != exp)
        print('%s expect=%-5s got=%-5s %s' % ('PASS' if got == exp else 'FAIL', exp, got, name))
    print('\n%d/%d pass' % (len(CASES) - bad, len(CASES)))
    return bad

if __name__ == '__main__':
    sys.exit(1 if main() else 0)
