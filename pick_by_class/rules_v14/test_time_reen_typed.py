"""Hand-written functions for time_reen_typed.py. SOLC_DIR=DIR python3 test_time_reen_typed.py   (DIR: solc-v0.8.19 and solc-v0.4.24)
A name that starts with bad_ must give exactly the class written after it; ok_ must give nothing."""
import re
import sys

import time_reen_typed as R

NEW = '''pragma solidity 0.8.19;
interface IERC721Receiver { function onERC721Received(address, address, uint256, bytes calldata) external returns (bytes4); }
library Address {
    function isContract(address a) internal view returns (bool) { return a.code.length > 0; }
    function sendValue(address payable r, uint a) internal { require(address(this).balance >= a); (bool ok, ) = r.call{value: a}(""); require(ok); }
}
contract N {
    using Address for address;
    mapping(uint => address) o; mapping(address => uint) b; uint public supply; uint s = 1;
    modifier guardX() { require(s != 2); s = 2; _; s = 1; }
    function _mint(address t, uint id) internal virtual { require(o[id] == address(0)); b[t] += 1; o[id] = t; supply++; }
    function balanceOf(address a) public view returns (uint) { return b[a]; }
    function _safeMint(address t, uint id) internal virtual { _mint(t, id); require(_chk(t, id)); }
    function _chk(address t, uint id) private returns (bool) {
        if (t.isContract()) { try IERC721Receiver(t).onERC721Received(msg.sender, address(0), id, "") returns (bytes4 r) {
            return r == IERC721Receiver(t).onERC721Received.selector; } catch { revert(); } }
        return true;
    }
}
contract A is N {
    using Address for address payable;
    mapping(address => uint) minted; mapping(address => uint) bal; mapping(address => bool) claimed; mapping(uint => bool) used;
    mapping(address => bool) minter; mapping(address => uint) last; address owner; address[] players; uint manual; bool once; uint fresh; uint gasCap; mapping(address => uint) isController;
    function bad_Reentrancy_limit(uint n) external { require(minted[msg.sender] + n <= 2); for (uint i; i < n; i++) _safeMint(msg.sender, supply + 1); minted[msg.sender] += n; }
    function bad_Reentrancy_claim() external { require(!claimed[msg.sender], "x"); _safeMint(msg.sender, supply); claimed[msg.sender] = true; }
    function bad_Reentrancy_signed(bytes32 h, uint8 v, bytes32 x, bytes32 y) external { require(ecrecover(keccak256(abi.encode(msg.sender, h)), v, x, y) == owner); require(!claimed[msg.sender], "x"); _safeMint(msg.sender, supply); claimed[msg.sender] = true; }
    function _may(address a) internal view returns (bool) { if (claimed[a]) return false; return true; }
    function bad_Reentrancy_answer() external { require(_may(msg.sender)); _safeMint(msg.sender, supply); claimed[msg.sender] = true; }
    function bad_Reentrancy_ticket(uint t) external { require(!used[t], "x"); _safeMint(msg.sender, supply); used[t] = true; }
    function bad_Reentrancy_cached(uint a) external { uint q = bal[msg.sender]; require(q >= a); (bool k, ) = msg.sender.call{value: a}(""); require(k); bal[msg.sender] = q - a; }
    function bad_Reentrancy_library() external { uint q = bal[msg.sender]; payable(msg.sender).sendValue(q); bal[msg.sender] = 0; }
    function bad_Reentrancy_unchecked(uint a) external { require(bal[msg.sender] >= a); (bool k, ) = msg.sender.call{value: a}(""); require(k); unchecked { bal[msg.sender] -= a; } }
    function ok_lock() external guardX { require(!claimed[msg.sender], "x"); _safeMint(msg.sender, supply); claimed[msg.sender] = true; }
    function ok_order() external { require(!claimed[msg.sender], "x"); claimed[msg.sender] = true; _safeMint(msg.sender, supply); }
    function ok_no_contracts() external { require(tx.origin == msg.sender); require(!claimed[msg.sender], "x"); _safeMint(msg.sender, supply); claimed[msg.sender] = true; }
    function ok_owner() external { require(owner == msg.sender); require(!claimed[msg.sender], "x"); _safeMint(msg.sender, supply); claimed[msg.sender] = true; }
    function ok_role(uint t) external { require(minter[msg.sender]); require(!used[t], "x"); _safeMint(msg.sender, supply); used[t] = true; }
    function ok_stored_role() external { require(isController[msg.sender] == 1); require(!claimed[msg.sender]); _safeMint(msg.sender, supply); claimed[msg.sender] = true; }
    function ok_stored_gas() external { uint q = bal[msg.sender]; (bool k, ) = msg.sender.call{value: q, gas: gasCap}(""); require(k); bal[msg.sender] = 0; }
    function bad_Reentrancy_gasleft() external { uint q = bal[msg.sender]; (bool k, ) = msg.sender.call{value: q, gas: gasleft()}(""); require(k); bal[msg.sender] = 0; }
    function ok_checked_subtraction(uint a) external { require(bal[msg.sender] >= a); (bool k, ) = msg.sender.call{value: a}(""); require(k); bal[msg.sender] -= a; }
    function ok_same_id() external { require(!claimed[msg.sender]); _safeMint(msg.sender, manual); claimed[msg.sender] = true; manual++; }
    function ok_other_check() external { require(balanceOf(msg.sender) == 0); require(!claimed[msg.sender]); _safeMint(msg.sender, supply); claimed[msg.sender] = true; }
    function ok_refund(uint t) external payable { require(!used[t]); (bool k, ) = msg.sender.call{value: msg.value - 1}(""); require(k); used[t] = true; }
    function ok_cooldown() external { require(last[msg.sender] + 10 < block.timestamp); _safeMint(msg.sender, supply); last[msg.sender] = block.timestamp; }
    function ok_checked_again(uint t) external { require(!used[t]); (bool k, ) = msg.sender.call{value: 1}(""); require(k); require(!used[t]); used[t] = true; }
    function ok_grows(address r) external payable { require(bal[r] > 0); _safeMint(msg.sender, supply); bal[r] += msg.value; }
    function ok_same_id_skipped() external { require(!claimed[msg.sender]); if (manual == 9) manual++; _safeMint(msg.sender, manual); manual++; claimed[msg.sender] = true; }
    function ok_plain_mint() external { require(!claimed[msg.sender]); _mint(msg.sender, supply); claimed[msg.sender] = true; }
    function rnd(uint m) internal view returns (uint) { return uint(keccak256(abi.encodePacked(block.timestamp, msg.sender))) % m; }
    function bad_Timestamp_winner() external { uint w = rnd(players.length); payable(players[w]).transfer(address(this).balance); }
    function bad_Timestamp_gate() external payable { if (rnd(2) == 0) payable(msg.sender).transfer(2 * msg.value); }
    function bad_Timestamp_amount() external payable { uint p; if (rnd(100) < 10) p = 5; else p = 1; payable(msg.sender).transfer(p); }
    function bad_Timestamp_token() external { _mint(msg.sender, rnd(10000)); }
    function ok_controller_id() external { require(isController[msg.sender] == 1); _mint(msg.sender, rnd(10000)); }
    function _luck() private returns (bool) { if (rnd(2) == 0) { return once = false; } else { return once = true; } }
    function bad_Timestamp_after_hook() external { _safeMint(msg.sender, supply); bool w = _luck(); if (w) payable(msg.sender).transfer(1); }
    function ok_id() external { bytes32 id = keccak256(abi.encodePacked(block.timestamp)); payable(msg.sender).transfer(uint(id)); }
    function ok_owner_draw() external { require(msg.sender == owner); payable(players[rnd(players.length)]).transfer(1); }
    function ok_window() external { require(block.timestamp % 1 days < 3600); payable(msg.sender).transfer(1); }
    function _pay() internal { if (last[msg.sender] == 0 && rnd(5) == 1) payable(msg.sender).transfer(1); }
    function ok_branch_off() external { last[msg.sender] = 1; _pay(); }
    function bad_Timestamp_branch_on() external { _pay(); }
    function ok_unused() external { fresh = rnd(7); }
}
'''
TARGET = '''pragma solidity 0.8.19;
interface IERC20 { function transfer(address, uint) external returns (bool); function transferFrom(address, address, uint) external returns (bool); function balanceOf(address) external view returns (uint); }
interface INFT { function safeTransferFrom(address, address, uint) external; }
interface ICall { function onFlash(uint) external; }
contract Market {
    struct Deal { address seller; address bidder; uint bid; uint pot; } mapping(address => mapping(uint => Deal)) deals; mapping(address => bool) approvedNft; mapping(uint => address) tokenOf; mapping(uint => uint) eth; address owner; address fixedNft;
    function open(address nft, uint id) external { deals[nft][id].seller = msg.sender; }
    function setToken(uint id, address t) external { tokenOf[id] = t; }
    function setFixed(address t) external { require(msg.sender == owner); fixedNft = t; }
    function bid(address nft, uint id) external payable { deals[nft][id].bidder = msg.sender; deals[nft][id].bid = msg.value; }
    function bad_Reentrancy_cancel(address nft, uint id) external { Deal storage d = deals[nft][id]; require(d.seller == msg.sender); payable(d.bidder).transfer(d.bid); INFT(nft).safeTransferFrom(address(this), d.seller, id); d.bid = 0; d.seller = address(0); }
    function bad_Reentrancy_copy(address nft, uint id) external { Deal memory d = deals[nft][id]; INFT(nft).safeTransferFrom(address(this), d.bidder, id); payable(d.seller).transfer(d.bid); delete deals[nft][id]; }
    function bad_Reentrancy_stored(uint id) external { require(eth[id] > 0); payable(msg.sender).transfer(eth[id]); IERC20(tokenOf[id]).transfer(msg.sender, 1); delete eth[id]; }
    function ok_cleared_first(address nft, uint id) external { Deal memory d = deals[nft][id]; delete deals[nft][id]; INFT(nft).safeTransferFrom(address(this), d.bidder, id); payable(d.seller).transfer(d.bid); }
    function ok_read_after(address nft, uint id) external { INFT(nft).safeTransferFrom(address(this), msg.sender, id); payable(deals[nft][id].seller).transfer(deals[nft][id].bid); delete deals[nft][id]; }
    function ok_approved(address nft, uint id) external { require(approvedNft[nft]); Deal memory d = deals[nft][id]; INFT(nft).safeTransferFrom(address(this), d.bidder, id); payable(d.seller).transfer(d.bid); delete deals[nft][id]; }
    function ok_bought(address nft, uint id) external payable { Deal memory d = deals[nft][id]; require(msg.value == d.bid); INFT(nft).safeTransferFrom(address(this), msg.sender, id); payable(d.seller).transfer(d.bid); delete deals[nft][id]; }
    function ok_fixed(uint id) external { require(eth[id] > 0); payable(msg.sender).transfer(eth[id]); INFT(fixedNft).safeTransferFrom(address(this), msg.sender, id); delete eth[id]; }
}
contract Pool {
    IERC20 token; mapping(address => uint) shares; uint s = 1; uint calls;
    modifier nonReentrant() { require(s == 1); s = 2; _; s = 1; }
    function deposit(uint a) external { token.transferFrom(msg.sender, address(this), a); shares[msg.sender] += a; }
    function bad_Reentrancy_flash(uint a) external { uint b = token.balanceOf(address(this)); token.transfer(msg.sender, a); ICall(msg.sender).onFlash(a); require(token.balanceOf(address(this)) >= b); }
    function bad_Reentrancy_received(address t) external { uint b = token.balanceOf(address(this)); ICall(t).onFlash(1); uint c = token.balanceOf(address(this)); shares[msg.sender] += c - b; }
    function ok_swap(address t) external { uint b = token.balanceOf(address(this)); ICall(t).onFlash(1); uint c = token.balanceOf(address(this)) - b; token.transfer(msg.sender, c); }
    function ok_own_token() external { uint b = token.balanceOf(address(this)); token.transferFrom(msg.sender, address(this), 5); shares[msg.sender] += token.balanceOf(address(this)) - b; }
}
contract PoolLocked {
    IERC20 token; mapping(address => uint) shares; uint s = 1;
    modifier nonReentrant() { require(s == 1); s = 2; _; s = 1; }
    function deposit(uint a) external nonReentrant { token.transferFrom(msg.sender, address(this), a); shares[msg.sender] += a; }
    function ok_flash_locked(uint a) external nonReentrant { uint b = token.balanceOf(address(this)); token.transfer(msg.sender, a); ICall(msg.sender).onFlash(a); require(token.balanceOf(address(this)) >= b); }
}
contract Lender {
    IERC20 token;
    function ok_flash_no_deposit(uint a) external { uint b = token.balanceOf(address(this)); token.transfer(msg.sender, a); ICall(msg.sender).onFlash(a); require(token.balanceOf(address(this)) >= b); }
}
'''
OLD = '''pragma solidity ^0.4.19;
contract L { function AddMessage(address a, uint v) public; }
contract B {
    mapping(address => uint) bal; L log;
    function bad_Reentrancy_call(uint a) public { require(bal[msg.sender] >= a); if (msg.sender.call.value(a)()) { bal[msg.sender] -= a; } }
    function bad_Reentrancy_throw() public { if (bal[msg.sender] == 0) throw; require(msg.sender.call.value(bal[msg.sender])()); bal[msg.sender] = 0; }
    function ok_order(uint a) public { require(bal[msg.sender] >= a); bal[msg.sender] -= a; msg.sender.call.value(a)(); }
    function ok_transfer(uint a) public { require(bal[msg.sender] >= a); msg.sender.transfer(a); bal[msg.sender] -= a; }
    function ok_gas(uint a) public { require(bal[msg.sender] >= a); msg.sender.call.value(a).gas(2300)(); bal[msg.sender] -= a; }
    function ok_honeypot(uint a) public { require(bal[msg.sender] >= a); if (msg.sender.call.value(a)()) { bal[msg.sender] -= a; log.AddMessage(msg.sender, a); } }
    function bad_Timestamp_dice() public payable { uint r = uint(keccak256(now, msg.sender)) % 6; if (r == 5) msg.sender.transfer(this.balance); }
}
'''


def main():
    wrong = 0
    for src in (NEW, TARGET, OLD):
        facts, status = R.analyze({'a.sol': src})
        assert facts is not None, status
        got = {}
        for f in facts:
            got.setdefault(f['function'], set()).add(R.PIDS[f['pid']])
        LIMIT = {'bad_Reentrancy_limit', 'bad_Reentrancy_claim', 'bad_Reentrancy_answer'}                        # only passes a per-address limit
        for f in facts:
            if f['function'].startswith('bad_Re') and (f['pid'] == 'REEN_V14_LIMIT') != (f['function'] in LIMIT):
                wrong += 1
                print('WRONG TIER', f['function'], f['pid'])
        for name in re.findall(r'function ((?:bad|ok)_\w+)', src):
            want = {name.split('_')[1]} if name.startswith('bad_') else set()
            if got.get(name, set()) != want:
                wrong += 1
                print('WRONG', name, got.get(name))
    assert R.detect({'a.sol': NEW}) == []                                    # flag off
    print('ok' if not wrong else '%d wrong' % wrong)
    return wrong


if __name__ == '__main__':
    sys.exit(bool(main()))
