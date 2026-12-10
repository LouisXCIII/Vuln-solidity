r"""ctu_v13.py - CallToUnknown: an authorization predicate that trusts the contract itself,
in a contract that also lets any caller make it call itself.

This is the ATN attack (0x461733c17b..., May 2018; sec-bit A15 custom-fallback-bypass-ds-auth,
the only address on that list, and A16 custom-call-abuse). Two facts, both syntactic, read off
one verified source bundle:

  S  in THIS function - a predicate returning bool that grants the request when the caller is
     the contract itself:

         function isAuthorized(address src, bytes4 sig) internal view returns (bool) {
             if (src == address(this)) {
                 return true;                      <-- the anchor
             } else if (src == owner) { ...
             } else { return authority.canCall(src, this, sig); }

  C  somewhere in the same source - a low-level call whose TARGET and SELECTOR both come from
     the caller, so anyone can make the contract call an arbitrary function of an arbitrary
     address, this contract included:

         receiver.call.value(0)(bytes4(keccak256(_custom_fallback)), _from, _amount, _data);

With both, `transferFrom(victim, ATN_ITSELF, 0, "", "setOwner(address)")` makes the token call
its own setOwner; msg.sender inside that call is the token, S returns true, and the attacker
owns the contract. Neither half is a bug alone: S on its own is dapphub's ds-auth, which
MakerDAO and hundreds of sound contracts use, and C on its own is ERC223's custom_fallback,
which CTU_007/CTU_008 already anchor where it is reachable. The conjunction is what the
exploit needs, and it is the "call to the unknown" of Atzei-Bartoletti-Cimoli (A Survey of
Attacks on Ethereum Smart Contracts, FC 2017) in its sharpest form: control flow re-enters
this contract's own authority gate through a callee the contract does not know.

Measured before keeping (G34): 4 of 820 cve_v1 contracts, 0 of 774 examined-clean contracts.
All 4 are on sec-bit's A16 list, which is a contract-level label this predicate had no part in
making; 3 of the 4 are the same shape as ATN (S in isAuthorized, C in transferFrom).

The rule needs the whole source for C, not just the function body, so the module declares
NEEDS_SOURCE and _detect_v11 calls anchors(body, src).
"""

import re

NEEDS_SOURCE = True

# `== address(this)`, `address(this) ==`, `== this`, `this ==`. `!=` is NOT this shape: the
# interesting branch is the one that GRANTS on a self-call.
_SELF_EQ = re.compile(r'(?:==\s*address\s*\(\s*this\s*\)|address\s*\(\s*this\s*\)\s*==|'
                      r'==\s*this\b|\bthis\s*==)')
_RET_BOOL = re.compile(r'\breturns\s*\(\s*bool\b')
_RETURN_TRUE = re.compile(r'\breturn\s+true\s*;')

# `.call`, `.call.value(0)`, `.call.gas(g).value(0)`, `.call{value: 0}`, then the arguments.
_CALL_PRE = r'\.\s*call\s*(?:\.\s*\w+\s*\([^()]*\)\s*|\{[^{}]*\}\s*)*'
# selector built from a caller-supplied string/bytes
_SEL_FROM_ARG = re.compile(_CALL_PRE + r'\(\s*bytes4\s*\(\s*(?:keccak256|sha3)\s*\(\s*(\w+)')
# the whole payload is one caller-supplied value
_DATA_FROM_ARG = re.compile(_CALL_PRE + r'\(\s*(\w+)\s*\)')

_FN_HEAD = re.compile(r'\bfunction\s+(\w*)\s*\(')


def _match_paren(s, i):
    """index of the paren matching the one at i, or -1."""
    d = 0
    for j in range(i, len(s)):
        if s[j] == '(':
            d += 1
        elif s[j] == ')':
            d -= 1
            if d == 0:
                return j
    return -1


def _match_brace(s, i):
    d = 0
    for j in range(i, len(s)):
        if s[j] == '{':
            d += 1
        elif s[j] == '}':
            d -= 1
            if d == 0:
                return j
    return -1


def _params_and_body(src, m):
    """(param names, body text) for the function header matched at m, or None."""
    o = src.find('(', m.start())
    if o < 0:
        return None
    c = _match_paren(src, o)
    if c < 0:
        return None
    names = set()
    for p in src[o + 1:c].split(','):
        parts = p.split()
        if len(parts) > 1:
            names.add(parts[-1])
    b = src.find('{', c)
    if b < 0:
        return None
    # a declaration with no body (interface / abstract): the next `;` comes first
    semi = src.find(';', c)
    if 0 <= semi < b:
        return None
    e = _match_brace(src, b)
    if e < 0:
        return None
    return names, src[b:e + 1]


def caller_controlled_call(src):
    """True when some function in src passes one of its own parameters to a low-level call as
    the selector or as the whole payload."""
    for m in _FN_HEAD.finditer(src):
        pb = _params_and_body(src, m)
        if not pb:
            continue
        names, body = pb
        if not names:
            continue
        for rx in (_SEL_FROM_ARG, _DATA_FROM_ARG):
            for h in rx.finditer(body):
                if h.group(1) in names:
                    return True
    return False


def _self_trust_line(body):
    """Relative line of a `return true` granted on a self-call, or -1.

    The comparison and the return must be in the same branch: the governing `if (...)`'s own
    parentheses are matched, and only its branch is read. A bare branch ends at the first `;`.
    """
    if not _RET_BOOL.search(body.split('{', 1)[0] if '{' in body else body):
        return -1
    for m in _SELF_EQ.finditer(body):
        # the `if (` whose parentheses contain this comparison
        start = -1
        for k in re.finditer(r'\b(?:if|else\s+if)\s*\(', body[:m.start()]):
            o = body.find('(', k.start())
            c = _match_paren(body, o)
            if c > m.start():
                start = c
        if start < 0:
            continue
        rest = body[start + 1:]
        b = rest.find('{')
        semi = rest.find(';')
        if 0 <= b and (semi < 0 or b < semi):
            e = _match_brace(rest, b)
            branch = rest[b:e + 1] if e > 0 else rest[b:]
        else:
            branch = rest[:semi + 1] if semi >= 0 else rest
        if _RETURN_TRUE.search(branch):
            return body.count('\n', 0, m.start())
    return -1


def fires(body, src=None):
    try:
        if src is None or not caller_controlled_call(src):
            return False
        return _self_trust_line(body) >= 0
    except Exception:
        return False


def anchors(body, src=None):
    try:
        if src is None or not caller_controlled_call(src):
            return []
        rel = _self_trust_line(body)
        return [('CTU_V13_SELF_AUTH_CALLABLE', rel)] if rel >= 0 else []
    except Exception:
        return []


KEEP = frozenset({'CTU_V13_SELF_AUTH_CALLABLE'})
