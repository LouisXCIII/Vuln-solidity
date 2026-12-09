"""selftest_v11.py - anchors() must agree with fires_kept() on pids, and report a line inside the body."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import acc_v11, ree_v11, ret_v12, gas_v12, ree_v12, acc_v12, int_v13, tod_v14

CASES = [
    'function sweep() external { payable(owner).transfer(address(this).balance); }',
    'function kill(address a) public { require(tx.origin == a); selfdestruct(payable(a)); }',
    'function setUint(bytes32 _key, uint _v) external { assembly { sstore(_key, _v) } }',
    'function upgradeTo(address i) external { _setImplementation(i); }',
    'function emergencyWithdraw(uint256 p) public {\n  UserInfo storage u = userInfo[p][msg.sender];\n'
    '  pool.lpToken.safeTransfer(msg.sender, u.amount);\n  u.amount = 0;\n}',
    'function _w(IAngel a, uint256 x) internal nonReentrant {\n  AngelInfo storage i = _angelInfos[a];\n'
    '  a.withdraw(i.pid, x);\n  i.totalBalance = i.totalBalance - x;\n}',
    'function nothing(uint a) public pure returns (uint) { return a + 1; }',
    'function g(IERC20 t) public { t.transfer(a, b); }',
    'function h() public { payable(x).transfer(v); }',
    'function i(IERC20 e) public { require(e.transfer(r, a)); }',
    'function j() public { (bool ok, ) = x.call(d); require(ok); }',
    'function k() public { token.safeApprove(v, 1); }',
    'function l() public { uint256 n = poolInfo.length; for (uint i=0;i<n;++i) { updatePool(i); } }',
    'function m() public { for (uint i=0;i<poolInfo.length;++i) updatePool(i); }',
]
bad = 0
for M, fk in ((acc_v11, acc_v11.fires_kept), (ree_v11, ree_v11.fires_kept),
              (ret_v12, ret_v12.fires_kept), (gas_v12, gas_v12.fires_kept),
              (ree_v12, ree_v12.fires_kept), (acc_v12, acc_v12.fires_kept),
              (int_v13, int_v13.fires_kept), (tod_v14, tod_v14.fires_kept)):
    for b in CASES:
        want, got = fk(b), M.anchors(b)
        pids = {p for p, _l in got}
        nmax = b.count('\n')
        if pids != want:
            print('MISMATCH %s: fires_kept=%s anchors=%s' % (M.__name__, sorted(want), sorted(pids))); bad += 1
        for p, l in got:
            if not (0 <= l <= nmax):
                print('LINE OUT OF RANGE %s %s: %d not in [0,%d]' % (M.__name__, p, l, nmax)); bad += 1
print('selftest_v11: %s' % ('FAIL (%d)' % bad if bad else 'ok'))
sys.exit(1 if bad else 0)
