"""Cases for ctu_v13.CTU_V13_SELF_AUTH_CALLABLE (G34).

The predicates are called directly, not through fires(), which swallows exceptions - that is
how ten positive cases of ACC_V12_VERIFY_REVERSED once read as "did not fire" over an
undefined name (G30).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ctu_v13 as C

ATN_AUTH = '''function isAuthorized(address src, bytes4 sig) internal view returns (bool) {
    if (src == address(this)) {
        return true;
    } else if (src == owner) {
        return true;
    } else if (authority == DSAuthority(0)) {
        return false;
    } else {
        return authority.canCall(src, this, sig);
    }
}'''

ATN_CALL_SRC = '''function transferFrom(address _from, address _to, uint256 _amount, bytes _data, string _custom_fallback)
    public
    returns (bool success)
{
    require(super.transferFrom(_from, _to, _amount));
    if (isContract(_to)) {
        ERC223ReceivingContract receiver = ERC223ReceivingContract(_to);
        receiver.call.value(0)(bytes4(keccak256(_custom_fallback)), _from, _amount, _data);
    }
    return true;
}'''

# ---- fact C: a caller-supplied selector or payload reaching a low-level call
C_YES = [
    ATN_CALL_SRC,
    'function f(address t, bytes d) public { t.call(d); }',
    'function f(address t, string s) public { t.call(bytes4(sha3(s))); }',
    'function f(address t, string s) public { t.call{value: 0}(bytes4(keccak256(s)), 1); }',
]
C_NO = [
    # selector is a literal, not the caller's
    'function f(address t, uint v) public { t.call(bytes4(keccak256("tokenFallback(address,uint256)")), msg.sender, v); }',
    # payload is a local the function built, not a parameter
    'function f(address t) public { bytes memory d = hex"00"; t.call(d); }',
    # typed call, not low level
    'function f(address t, uint v) public { IERC20(t).transfer(msg.sender, v); }',
    # a declaration with no body must not be read as one
    'function tokenFallback(address _from, uint256 _value, bytes _data) public;',
]

# ---- fact S: a bool predicate that grants on a self-call
S_YES = [
    ATN_AUTH,
    'function ok(address s) public view returns (bool) { if (s == address(this)) return true; return false; }',
    'function ok(address s) internal returns (bool) { if (address(this) == s) { return true; } return false; }',
]
S_NO = [
    # grants on the OWNER, not on itself
    'function ok(address s) public view returns (bool) { if (s == owner) return true; return false; }',
    # tests the self-call and REFUSES it - the safe version of the same contract
    'function ok(address s) public view returns (bool) { if (s == address(this)) return false; return s == owner; }',
    # not a bool predicate: the same comparison in ordinary bookkeeping
    'function send(address s) public { if (s == address(this)) { balances[s] += 1; } }',
    # `!=` is the other branch; it does not grant on a self-call
    'function ok(address s) public view returns (bool) { if (s != address(this)) return true; return false; }',
    # returns true, but in a different branch from the self-test
    'function ok(address s) public view returns (bool) { if (s == address(this)) { return false; } '
    'else if (s == owner) { return true; } return false; }',
]

fails = 0
for i, s in enumerate(C_YES):
    if not C.caller_controlled_call(s):
        print('C_YES[%d] did not fire' % i); fails += 1
for i, s in enumerate(C_NO):
    if C.caller_controlled_call(s):
        print('C_NO[%d] fired' % i); fails += 1
for i, s in enumerate(S_YES):
    if C._self_trust_line(s) < 0:
        print('S_YES[%d] did not fire' % i); fails += 1
for i, s in enumerate(S_NO):
    if C._self_trust_line(s) >= 0:
        print('S_NO[%d] fired' % i); fails += 1

# ---- the conjunction, and the anchor line
got = C.anchors(ATN_AUTH, ATN_AUTH + '\n' + ATN_CALL_SRC)
if got != [('CTU_V13_SELF_AUTH_CALLABLE', 1)]:
    print('ATN conjunction: expected [(pid, 1)], got %r' % (got,)); fails += 1
# S without C must not fire: ds-auth on its own is dapphub's, used by sound contracts
if C.anchors(ATN_AUTH, ATN_AUTH):
    print('S without C fired'); fails += 1
# C without S must not fire
if C.anchors(ATN_CALL_SRC, ATN_AUTH + '\n' + ATN_CALL_SRC):
    print('C without S fired'); fails += 1

n = len(C_YES) + len(C_NO) + len(S_YES) + len(S_NO) + 3
print('%d/%d cases pass' % (n - fails, n))
sys.exit(1 if fails else 0)
