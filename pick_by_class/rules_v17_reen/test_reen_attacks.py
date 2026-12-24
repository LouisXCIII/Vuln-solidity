"""SOLC_DIR=DIR python3 test_reen_attacks.py   (solc-v0.8.19). Every shape has a function that must alert and near twins that must not."""
import re
import sys

import reen_attacks as R

HEAD = '''pragma solidity 0.8.19;
interface I20 { function transfer(address, uint) external returns (bool); function transferFrom(address, address, uint) external returns (bool); function balanceOf(address) external view returns (uint); function mint(address, uint) external; }
interface I721 { function safeTransferFrom(address, address, uint) external; function transferFrom(address, address, uint) external; }
interface I1155 { function safeTransferFrom(address, address, uint, uint, bytes calldata) external; function balanceOf(address, uint) external view returns (uint); }
interface IComptroller { function redeemAllowed(address, address, uint) external returns (uint); }
interface IRouter { function execute(bytes calldata, uint) external payable; }
'''
SRC = HEAD + '''
contract Stake {
    I721 nft; I20 coin; I1155 items; bool on; uint s = 1; enum Kind { CLAIM, UNSTAKE }
    struct S { address owner; uint amount; uint since; }
    mapping(uint => S) stakes; mapping(address => uint) held; mapping(address => uint) quota;
    modifier nonReentrant() { require(s == 1); s = 2; _; s = 1; }
    function bad_NFT_OUT_reward(uint id) external { S memory a = stakes[id]; require(a.owner == msg.sender); nft.safeTransferFrom(address(this), msg.sender, id); coin.transfer(msg.sender, (block.timestamp - a.since) * 5); delete stakes[id]; }
    function bad_NFT_OUT_before(uint id) external { require(stakes[id].owner == msg.sender); coin.mint(msg.sender, stakes[id].amount); nft.safeTransferFrom(address(this), msg.sender, id); delete stakes[id]; }
    function bad_NFT_OUT_items() external { items.safeTransferFrom(address(this), msg.sender, 1, held[msg.sender], ''); held[msg.sender] = 0; }
    function ok_order(uint id) external { S memory a = stakes[id]; require(a.owner == msg.sender); delete stakes[id]; nft.safeTransferFrom(address(this), msg.sender, id); coin.transfer(msg.sender, a.amount); }
    function ok_lock(uint id) external nonReentrant { S memory a = stakes[id]; require(a.owner == msg.sender); nft.safeTransferFrom(address(this), msg.sender, id); coin.transfer(msg.sender, a.amount); delete stakes[id]; }
    function ok_no_hook(uint id) external { S memory a = stakes[id]; require(a.owner == msg.sender); nft.transferFrom(address(this), msg.sender, id); coin.transfer(msg.sender, a.amount); delete stakes[id]; }
    function ok_only_the_nft(uint id) external { require(stakes[id].owner == msg.sender); nft.safeTransferFrom(address(this), msg.sender, id); delete stakes[id]; }
    function ok_checked(uint q) external { require(held[msg.sender] >= q); items.safeTransferFrom(address(this), msg.sender, 1, q, ''); held[msg.sender] -= q; }
    function ok_compared() external { uint b = items.balanceOf(address(this), 1); uint q = held[msg.sender]; items.safeTransferFrom(address(this), msg.sender, 1, q, ''); require(items.balanceOf(address(this), 1) + q == b); held[msg.sender] = 0; }
    function ok_purchase_limit(uint q) external payable { require(msg.value >= q && quota[msg.sender] >= q); items.safeTransferFrom(address(this), msg.sender, 1, q, ''); quota[msg.sender] = 0; }
    function _run(uint id, Kind k) internal { S memory a = stakes[id]; require(a.owner == msg.sender); if (k == Kind.UNSTAKE) { nft.safeTransferFrom(address(this), msg.sender, id); delete stakes[id]; } else { stakes[id].since = block.timestamp; } coin.transfer(msg.sender, a.amount); }
    function ok_claim_only(uint id) external { _run(id, Kind.CLAIM); }
    function bad_NFT_OUT_by_kind(uint id) external { _run(id, Kind.UNSTAKE); }
}
contract Market {
    IComptroller comptroller; uint s = 1; mapping(address => uint) public accountTokens; mapping(address => uint) hiddenOne;
    modifier nonReentrant() { require(s == 1); s = 2; _; s = 1; }
    function bad_MARKET_redeem(uint q) external nonReentrant { require(comptroller.redeemAllowed(address(this), msg.sender, q) == 0); uint left = accountTokens[msg.sender] - q; (bool ok, ) = msg.sender.call{value: q}(""); require(ok); accountTokens[msg.sender] = left; }
    function ok_market_order(uint q) external nonReentrant { require(comptroller.redeemAllowed(address(this), msg.sender, q) == 0); accountTokens[msg.sender] -= q; (bool ok, ) = msg.sender.call{value: q}(""); require(ok); }
    function ok_market_2300(uint q) external nonReentrant { require(comptroller.redeemAllowed(address(this), msg.sender, q) == 0); uint left = accountTokens[msg.sender] - q; payable(msg.sender).transfer(q); accountTokens[msg.sender] = left; }
    function ok_no_comptroller(uint q) external nonReentrant { uint left = accountTokens[msg.sender] - q; (bool ok, ) = msg.sender.call{value: q}(""); require(ok); accountTokens[msg.sender] = left; }
}
contract Price {
    uint debt; uint supply; uint other; mapping(address => uint) shares; mapping(address => uint) owed;
    function sell(uint q) external { shares[msg.sender] -= q; uint v = q * (address(this).balance + debt) / supply; supply -= q; payable(msg.sender).transfer(v); }
    function bad_PRICE_repay() external payable { uint d = owed[msg.sender]; if (msg.value > d) { (bool ok, ) = msg.sender.call{value: msg.value - d}(""); require(ok); } owed[msg.sender] = 0; debt = debt - d; }
    function ok_price_order() external payable { uint d = owed[msg.sender]; owed[msg.sender] = 0; debt = debt - d; if (msg.value > d) { (bool ok, ) = msg.sender.call{value: msg.value - d}(""); require(ok); } }
    function ok_other_slot() external payable { (bool ok, ) = msg.sender.call{value: msg.value / 2}(""); require(ok); other = other + 1; }
}
contract Router {
    I20 coin; I721 nft; IRouter router; mapping(address => uint) staked; address admin;
    function stake(uint q) external { coin.transferFrom(msg.sender, address(this), q); staked[msg.sender] += q; }
    function bad_ROUTER_buy(uint id, bytes calldata data) external payable { uint b = coin.balanceOf(address(this)); router.execute{value: msg.value}(data, 1); uint got = coin.balanceOf(address(this)) - b; require(got >= 1 ether); nft.transferFrom(address(this), msg.sender, id); }
    function ok_admin(uint id, bytes calldata data) external payable { require(msg.sender == admin); uint b = coin.balanceOf(address(this)); router.execute{value: msg.value}(data, 1); uint got = coin.balanceOf(address(this)) - b; require(got >= 1 ether); nft.transferFrom(address(this), msg.sender, id); }
    function ok_swap(bytes calldata data) external payable { uint b = coin.balanceOf(address(this)); router.execute{value: msg.value}(data, 1); uint got = coin.balanceOf(address(this)) - b; require(got >= 1 ether); coin.transfer(msg.sender, got); }
}
contract Party {
    I721 nft; struct D { address one; address two; bool open; uint a; uint b; } mapping(uint => D) deals; mapping(uint => D) fixedDeals;
    function edit(uint id, address two) external { require(deals[id].one == msg.sender); deals[id].two = two; }
    function editOpen(uint id, address two) external { require(fixedDeals[id].one == msg.sender && fixedDeals[id].open); fixedDeals[id].two = two; }
    function bad_PARTY_close(uint id) external { require(deals[id].two == msg.sender && deals[id].open); deals[id].open = false; nft.safeTransferFrom(address(this), deals[id].two, deals[id].a); nft.transferFrom(deals[id].two, deals[id].one, deals[id].b); }
    function ok_party_closed(uint id) external { require(fixedDeals[id].two == msg.sender && fixedDeals[id].open); fixedDeals[id].open = false; nft.safeTransferFrom(address(this), fixedDeals[id].two, fixedDeals[id].a); nft.transferFrom(fixedDeals[id].two, fixedDeals[id].one, fixedDeals[id].b); }
}
'''


def main():
    facts, status = R.analyze({'a.sol': SRC})
    assert facts is not None, status
    got, wrong, n = {}, 0, 0
    for f in facts: got.setdefault(f['function'], set()).add(f['pid'])
    for name in re.findall(r'function (\w+)', SRC[len(HEAD):]):
        if name.startswith('_'): continue
        m = re.match(r'bad_([A-Z_]+)_[a-z]', name)
        want = {'REEN_V17_' + m.group(1)} if m else set()
        n += 1
        if got.get(name, set()) != want: wrong += 1; print('WRONG', name, got.get(name))
    assert R.detect({'a.sol': SRC}) == []                                       # flag off
    print('ok %d functions' % n if not wrong else '%d wrong' % wrong)
    return wrong


if __name__ == '__main__':
    sys.exit(bool(main()))
