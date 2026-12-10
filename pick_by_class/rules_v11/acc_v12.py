"""acc_v12.py - unauthenticated state mutation that acc_v11 has no vocabulary for.

Method, same as ree_v12. preflight_mech.py put AccessControl's remaining rule ceiling at 12 no_anchor
misses on DAppSCAN. The audit-directory split was applied FIRST (10 dev, 6 hold) and only the dev half
read. The 10 dev cases are five causes:

  3  A guard IS present and the function is annotated anyway: claimToken.mint is `onlyAdmin`,
     Controller.withdraw carries three modifiers. These are centralization findings - the auditor's point
     is that the admin can do this at all. 23 of 53 AccessControl annotations on DAppSCAN are this, which
     is a taxonomy question (charter rule 4), not something a rule can or should fire on.
  2  The Gearbox credit adapters again (SWC-124 on `_extractTokens(params.path)`), one audit directory.
  2  An unguarded external function writing accounting state from its parameters: claimToken.burn,
     ReferralFeeReceiver.updateReward.
  1  An unprotected initializer: TokenDrop.initialize assigns `factory = msg.sender` with no guard and no
     `initializer` modifier. Whoever calls it first owns the contract - the proxy-takeover class.
  1  receive() that writes accounting: LidoMevTxFeeVault adds msg.value to a running total.
  1  DapiServer.conditionPspDapiUpdate, which reaches its state update through a callee.

Three candidates were written and measured with probe_rule.py on both benchmarks before anything shipped:

  candidate              dappscan dev        dappscan hold       salzano            verdict
                         rec/lift  NEW/aud   rec/lift  NEW/aud   rec/lift  NEW
  ACC_V12_RECV_WRITES    .042/inf   1 / 1    .000/0.0   0 / 0    .035/21.1  1    KEEP
  ACC_V12_OPEN_INIT      .042/36.0  1 / 1    .000/0.0   0 / 0    .000/0.0   0    reject
  ACC_V12_SUPPLY_WRITE   .125/29.1  2 / 2    .000/0.0   0 / 0    .023/1.4   2    reject

ACC_V12_SUPPLY_WRITE is rejected on its own numbers: lift 1.4 on Salzano at fpr 0.0161 is almost no
information for a lot of noise. Its dev lift of 29.1 is what a rule looks like when it has been fitted
to the half it was written from.

ACC_V12_OPEN_INIT is the one worth arguing about, and it is rejected for consistency rather than because
the mechanism is doubtful. An unprotected initializer is one of the best-attested bug classes there is -
the proxy-takeover family - and its false-positive rate here is 0.0012. But its evidence is one dev case
from one audit directory, 0 on DAppSCAN hold and 0 on Salzano, which is the same evidence shape as
REE_V12_BAL_DELTA, and that was rejected. Applying a rule to one candidate and not the other would make
the whole measurement unreadable. Salzano is 0.4-era code with no proxies and no initializers at all, so
its 0 there is expected rather than informative; the honest statement is that this project's two
benchmarks cannot currently test it. It stays as code for the first benchmark that can.

ACC_V12_RECV_WRITES earns its place on the benchmark it was NOT fitted to: +1 on Salzano at lift 21.1 and
fpr 0.0017, with a mechanism that needs no interpretation - receive()/fallback() has no caller to
authenticate, so state it writes is written by whoever sends value.
"""
import os as _os
import re

from acc_v11 import split_decl, is_guarded, params_of, VIS_CLOSED

# receive() / fallback(), including the pre-0.6 nameless `function ()` form
RECV = re.compile(r'\breceive\s*\(\s*\)|\bfallback\s*\(\s*\)|\bfunction\s*\(\s*\)')
# an initializer, and the modifiers that make one safe
INIT = re.compile(r'\bfunction\s+(?:initialize|initialise|init|setup|configure|__\w*init\w*)\s*\(', re.I)
INIT_MOD = re.compile(r'\binitializer\b|\bonlyInitializing\b|\breinitializer\s*\(', re.I)
# a write to a name that is not a fresh local declaration
ANY_W = re.compile(r'^\s*(?!(?:u?int\w*|address|bool|bytes\w*|string|mapping|return|require|emit|if|for|while)\b)'
                   r'[A-Za-z_]\w*\s*(?:\[[^\]\n]*\])*\s*(?:\.\s*\w+\s*)*(?:=(?!=)|\+=|-=)', re.M)


def _recv_writes(decl, rest, body):
    if not RECV.search(decl) or is_guarded(body):
        return False
    return bool(ANY_W.search(rest))


# G48. The one-shot guard written BY HAND. `initializer` is a modifier, but most initializers in the
# wild re-implement it in the body - `require(slot0.sqrtPriceX96 == 0)`, `require(!sls._initialized)`,
# `require(reserve.aTokenAddress == address(0), RL_RESERVE_ALREADY_INITIALIZED)` - and that IS the
# protection. Measured on DeFiHackLabs pre-2025: this condition removes 9 of the 14 functions
# _open_init fired on that were not the attacked one, and keeps the one that was.
# The comparison must be against a name that is NOT a parameter: a parameter being zero says nothing
# about whether the function has run before, which is the whole point of the check.
# `require(x == 0)` and `if (x != 0) revert` are the same run-once guard written two ways, and the
# INVERSE of each is not a run-once guard at all: `require(x != 0)` demands the value already be set.
# So the accepted form depends on whether the branch reverts, which is why this is two patterns.
_REQCMP = re.compile(r'\b(?:require|assert)\s*\(([^;]{0,300}?)\)\s*;')
_IFREVERT = re.compile(r'\bif\s*\(([^;{]{0,300}?)\)\s*\{?\s*(?:revert\b|throw\b)')
_ZEROFORM = re.compile(r'==\s*(?:0|address\s*\(\s*0\s*\)|false)|'
                       r'(?:0|address\s*\(\s*0\s*\)|false)\s*==|'
                       r'!\s*[A-Za-z_][\w.\[\]]*')
_NONZEROFORM = re.compile(r'!=\s*(?:0|address\s*\(\s*0\s*\)|false)|'
                          r'(?:0|address\s*\(\s*0\s*\)|false)\s*!=|'
                          r'==\s*true|\btrue\s*==')
_IDENT_A = re.compile(r'[A-Za-z_]\w*')
# `auth` on its own is a guard; acc_v11.GUARD_MOD spells it `auth[A-Za-z]\w*`, which needs two more
# characters, so a bare `auth` modifier reads as unguarded. That gap belongs to is_guarded and to
# every rule that calls it, so it is recorded in the ledger and fixed here only for this rule.
_INIT_GUARD_MOD = re.compile(r'\b(?:auth|notInitiali[sz]ed|onlyUninitiali[sz]ed|oneTime|initOnce)\b')


_STR = re.compile(r'"[^"\n]*"|\'[^\'\n]*\'')


def _oneshot_guard(decl, rest):
    """a hand-written run-once check: require/if that a NON-PARAMETER name is still zero/unset.

    Two things this has to get right, both found by its own case file:
      - params_of returns (type, name) pairs, so comparing a bare name against them never matched and
        `require(_x == 0)` on a PARAMETER was read as a run-once check. A parameter being zero says
        nothing about whether the function has run before.
      - the revert message is a string literal, and `require(x == 0, "x")` otherwise contributes the
        identifier `x` from inside the message. String literals are blanked before anything is read.
    """
    try:
        pars = {n for _t, n in (params_of(decl) or ())}
    except Exception:
        pars = set()
    for pat, form in ((_REQCMP, _ZEROFORM), (_IFREVERT, _NONZEROFORM)):
        for m in pat.finditer(rest):
            cond = _STR.sub(' ', m.group(1) or '')
            if not form.search(cond):
                continue
            names = [n for n in _IDENT_A.findall(cond)
                     if n not in pars and n not in ('require', 'assert', 'if', 'address', 'false',
                                                    'true', 'uint', 'uint256', 'Errors', 'revert',
                                                    'throw')]
            if names:
                return True
    return False


def _open_init(decl, rest, body):
    if not INIT.search(decl) or INIT_MOD.search(decl) or is_guarded(body):
        return False
    if _INIT_GUARD_MOD.search(decl) or _oneshot_guard(decl, rest):
        return False
    return bool(ANY_W.search(rest))


# --- ACC_V12_ECRECOVER_ZERO ---------------------------------------------------------------------
# CVE-2018-10376, sec-bit A12 transferProxy-keccak256 / A13 approveProxy-keccak256. `ecrecover`
# returns address(0) when the signature does not recover - it does not revert. So
#
#     if (_from != ecrecover(h, _v, _r, _s)) revert();
#
# is satisfied by _from == address(0) and any malformed signature: the caller is then authorised
# AS address(0), and 0x0 is exactly the account burned tokens accumulate in. The authority of the
# whole function rests on the failure value of the recovery primitive being an acceptable principal.
# OpenZeppelin's ECDSA.recover exists because of this: it reverts instead of returning zero.
#
# The predicate needs three things, and the third is what makes it a rule rather than a grep:
#   1. a comparison between ecrecover's result and a named address, directly or through a local;
#   2. the named address is a PARAMETER of the same function, i.e. the attacker chooses it. Compared
#      against storage (`signerAddress`, `owner`) the attacker cannot supply 0, so the shape is not
#      the bug. Measured over the sec-bit corpora this one condition separates the two populations:
#      20 of 20 comparisons in the CVE-listed contracts are against a parameter (all of them in
#      transferProxy/approveProxy, which are the gold functions), while 92 of 159 in the
#      examined-clean corpus are against `signerAddress` or `msg.sender`;
#   3. neither side is rejected when zero.
# is_guarded() abstains on guarded and unreachable functions, which is not cosmetic here: the
# examined-clean corpus contains ShortOrder.claimDonations, the same shape with `onlyAdmin`, where
# the signature is not the authorisation boundary and an outsider cannot reach it at all.
ECREC_ASSIGN = re.compile(r'\b([A-Za-z_]\w*)\s*=\s*ecrecover\s*\(')
ECREC_CMP_L = re.compile(r'\b([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)?(?:!=|==)\s*ecrecover\s*\(')
# What follows a CLOSED ecrecover(...) call: `== name` / `!= name`. The call's argument list is found
# by counting parentheses, not by a regex: real call sites nest two and three deep
# (`ecrecover(keccak256("\x19...", keccak256(x)), v, rs[0], rs[1])`) and a bounded regex silently
# stops matching at the depth it was written for, which is a miss that looks like a clean abstain.
ECREC_AFTER = re.compile(r'^\s*(?:!=|==)\s*([A-Za-z_]\w*)')


def _ecrec_call_ends(text):
    """-> offsets just past the closing ')' of every ecrecover(...) call."""
    out = []
    for m in re.finditer(r'\becrecover\s*\(', text):
        depth, i = 0, m.end() - 1
        while i < len(text):
            if text[i] == '(':
                depth += 1
            elif text[i] == ')':
                depth -= 1
                if depth == 0:
                    out.append(i + 1)
                    break
            i += 1
    return out


def _zero_rejected(text, name):
    """-> True if `name` is compared against zero anywhere in the function."""
    n = re.escape(name)
    pat = (r'\b' + n + r'\s*(?:\[[^\]]*\]\s*)?(?:!=|==)\s*(?:address\s*\(\s*0+\s*\)|0x0+\b|0\b)'
           r'|(?:address\s*\(\s*0+\s*\)|0x0+\b|\b0)\s*(?:!=|==)\s*' + n + r'\b')
    return bool(re.search(pat, text))


def _ecrecover_zero(decl, rest, body):
    # default_public=True: see is_guarded. These are 0.4-era signature proxies and 8 of the 20
    # known-vulnerable bodies declare no visibility keyword at all.
    if 'ecrecover' not in rest or is_guarded(body, default_public=True):
        return False
    pnames = {n.lstrip('_') for _t, n in params_of(decl)}
    if not pnames:
        return False
    # (compared name, the names whose zero rejection would make this safe). For a direct comparison
    # the only thing that can be rejected is the parameter itself; when the result goes through a
    # local, rejecting THAT local is the usual safe spelling (`require(rec != address(0))`), so the
    # local has to be checked too or the rule fires on correct code.
    cands = []
    for m in ECREC_CMP_L.finditer(rest):
        cands.append((m.group(1), ()))
    for end in _ecrec_call_ends(rest):
        m = ECREC_AFTER.match(rest[end:end + 80])
        if m:
            cands.append((m.group(1), ()))
    for m in ECREC_ASSIGN.finditer(rest):
        loc = m.group(1)
        v = re.escape(loc)
        for c in re.finditer(r'\b' + v + r'\s*(?:!=|==)\s*([A-Za-z_]\w*)|'
                             r'\b([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)?(?:!=|==)\s*' + v + r'\b', rest):
            cands.append((c.group(1) or c.group(2), (loc,)))
    for name, also in cands:
        if not name or name.lstrip('_') not in pnames:
            continue
        if _zero_rejected(rest, name):
            continue
        if any(_zero_rejected(rest, x) for x in also):
            continue
        return True
    return False


# --- ACC_V12_SPEND_NO_ALLOW / ACC_V12_ALLOW_UNCHECKED_SUB ---------------------------------------
# sec-bit A18 allowAnyone, C1 centralAccount-transfer-anyone (CVE-2018-1000203, Soarcoin).
#
# MECHANISM, one sentence: the function moves tokens FROM an address parameter TO another address
# parameter, and nothing in the body constrains whether the first account consented.
#
# Both halves of that sentence are load-bearing.
#
#   debit of a parameter, not of msg.sender.  `balances[msg.sender] -= v` is an ordinary transfer and
#   is the caller spending their own money; `balances[_from] -= v` spends a third party's.
#
#   credit to a second parameter.  Without this the rule also fires on privileged burn / withdraw /
#   seize / sweep functions - DSToken.destroy carries the comment "do not require allowance" - and
#   acc_v11.py's docstring already settled that a missing-access-control rule firing on an
#   auditor's centralization finding is a false positive by its own definition.  Requiring a credit
#   to a second account states the claim as "moves A's tokens to B", which is the defect sec-bit
#   reports, and not "the admin has power", which is a taxonomy question.  On DAppSCAN that one
#   condition takes the fires from 50 to 11.
#
# is_guarded is deliberately NOT consulted. Soarcoin's zero_fee_transaction is `onlycentralAccount`
# and that modifier is the vulnerability: the central account can move any holder's balance, which is
# what CVE-2018-1000203 is about. A modifier naming authority cannot exempt a function whose defect
# is that it exercises authority over someone else's property. Visibility IS consulted, because an
# internal/private function has an in-contract caller that may have done the check (OpenZeppelin's
# _transfer is the common case) and the body alone cannot see it.
#
# Two shapes, kept as separate pids because they do not have the same era behaviour:
#
#   S1 ACC_V12_SPEND_NO_ALLOW        no allowance keyed by that account appears in the body at all.
#                                    Theft in any compiler era: the debit succeeds whenever the
#                                    balance suffices. This is C1 / zero_fee_transaction.
#   S2 ACC_V12_ALLOW_UNCHECKED_SUB   an allowance exists and is DECREMENTED but never CHECKED:
#                                        require(balances[_from] >= _value);
#                                        balances[_from] -= _value;
#                                        allowed[_from][msg.sender] -= _value;   <- never required
#                                    Exploitable only below 0.8, where that subtraction underflows
#                                    silently. From 0.8 the compiler reverts and the allowance is
#                                    enforced by the arithmetic, so the pid is era-gated (the one
#                                    0.8.10 fire measured on DAppSCAN, LunaFi claimToken, is exactly
#                                    this and is correctly dropped). This is A18 proper.
#
# CHECK vs WRITE is the distinction the whole rule rests on, and getting it wrong is what the first
# measurement showed: 127 of 155 fires on the negative corpus were the Zeppelin-era StandardToken
# `allowed[_from][s] = safeSub(_allowance, v)`, where the allowance IS enforced - by a subtraction
# that throws. A checked subtraction, a comparison, a comparison of a local the allowance was
# assigned to, an ERC721 `isApprovedForAll`/`getApproved` predicate, and an allowance keyed the wrong
# way round (CashMockup's `allowances[msg.sender][_from]`, a different defect) all count as checked.
BAL_NAME = re.compile(r'^_?(?:balances?|balanceOf|tokenBalance\w*|_balances?|holders?)$', re.I)
ALLOW_NAME = re.compile(r'allow|approv', re.I)
_CMP = r'(?:<=|>=|==|!=|<|>)'
_SAFE_LIB = re.compile(r'\b(?:safeSub|safeMath|SafeMath)\b', re.I)
_IDX_CHAIN = re.compile(r'\b([A-Za-z_]\w*)\s*((?:\s*\[[^\]\n]*\]|\s*\.\s*\w+)+)')


def _bal_maps(text):
    return {m.group(1) for m in re.finditer(r'\b([A-Za-z_]\w*)\s*\[', text) if BAL_NAME.match(m.group(1))}


def _debited(text, name, bals):
    n = re.escape(name)
    for b in bals:
        idx = re.escape(b) + r'\s*\[\s*' + n + r'\s*\]'
        if (re.search(idx + r'\s*-=', text)
                or re.search(idx + r'\s*=\s*' + idx + r'\s*-', text)
                or re.search(idx + r'\s*=\s*\w*[Ss]ub\s*\(\s*' + idx, text)
                or re.search(idx + r'\s*=\s*' + idx + r'\s*\.\s*sub\s*\(', text)):
            return True
    return False


def _debit_pos(text, name, bals):
    """-> offset of the debit of <bal>[name] in `text`, for the anchor line. -1 if not found."""
    n = re.escape(name)
    best = -1
    for b in bals:
        idx = re.escape(b) + r'\s*\[\s*' + n + r'\s*\]'
        for pat in (idx + r'\s*-=', idx + r'\s*=\s*' + idx + r'\s*-',
                    idx + r'\s*=\s*\w*[Ss]ub\s*\(\s*' + idx, idx + r'\s*=\s*' + idx + r'\s*\.\s*sub\s*\('):
            m = re.search(pat, text)
            if m and (best < 0 or m.start() < best):
                best = m.start()
    return best


def _credited(text, name, bals):
    n = re.escape(name)
    for b in bals:
        idx = re.escape(b) + r'\s*\[\s*' + n + r'\s*\]'
        if (re.search(idx + r'\s*\+=', text)
                or re.search(idx + r'\s*=\s*\w*[Aa]dd\s*\(\s*' + idx, text)
                or re.search(idx + r'\s*=\s*' + idx + r'\s*(?:\+|\.\s*add\s*\()', text)):
            return True
    return False


def _allow_mentioned(text, name):
    n = re.escape(name)
    for m in _IDX_CHAIN.finditer(text):
        if ALLOW_NAME.search(m.group(1)) and re.search(r'\[\s*' + n + r'\s*\]', m.group(2)):
            return True
    return False


def _allow_checked(text, name):
    """is an allowance for `name` CONSTRAINED, by a comparison or by arithmetic that throws?"""
    n = re.escape(name)
    if re.search(r'(?:require|assert|if)\s*\([^;{]{0,300}?'
                 r'(?:isApprovedForAll\s*\(|getApproved\s*\(|approvedAddress|allowance\s*\()', text):
        return True
    for m in _IDX_CHAIN.finditer(text):
        if not ALLOW_NAME.search(m.group(1)):
            continue
        if not re.search(r'\[\s*' + n + r'\s*\]', m.group(2)):
            return True            # keyed by something else: wrong-key check, not a missing one
        after = text[m.end():m.end() + 60]
        before = text[max(0, m.start() - 60):m.start()]
        if re.match(r'\s*' + _CMP, after) or re.search(_CMP + r'\s*$', before):
            return True
        if re.match(r'\s*=\s*(?:\w*[Ss]ub\s*\(|[A-Za-z_][\w\s.\[\]]*\.\s*sub\s*\()', after):
            return True
        if re.match(r'\s*=\s*[A-Za-z_][\w.\[\]]*\s*-\s*', after) and _SAFE_LIB.search(text):
            return True
        am = re.search(r'([A-Za-z_]\w*)\s*=\s*$', before)
        if am:
            loc = re.escape(am.group(1))
            if (re.search(r'\b' + loc + r'\s*' + _CMP + r'|' + _CMP + r'\s*' + loc + r'\b', text)
                    or re.search(r'\b' + loc + r'\s*\.\s*sub\s*\(|\w*[Ss]ub\s*\(\s*' + loc + r'\b', text)):
                return True
    return False


def _self_consent(text, name):
    n = re.escape(name)
    return bool(re.search(r'(?:require|assert|if)\s*\([^;{]{0,120}?(?:' + n + r'\s*==\s*msg\.sender|'
                          r'msg\.sender\s*==\s*' + n + r')', text))


def _spend_victim(decl, rest, shape):
    """-> the debited parameter name, or None."""
    if VIS_CLOSED.search(decl):
        return None
    bals = _bal_maps(rest)
    if not bals:
        return None
    addrs = [n for t, n in params_of(decl) if t.startswith('address') and n != 'msg']
    for p in addrs:
        if not _debited(rest, p, bals):
            continue
        if not any(_credited(rest, q, bals) for q in addrs if q != p):
            continue
        if _allow_checked(rest, p) or _self_consent(rest, p):
            continue
        if (_allow_mentioned(rest, p)) != (shape == 'S2'):
            continue
        return p
    return None


def _spend_no_allow(decl, rest, body):
    return _spend_victim(decl, rest, 'S1') is not None


def _allow_unchecked_sub(decl, rest, body):
    return _spend_victim(decl, rest, 'S2') is not None


# --- ACC_V12_FREE_CREDIT -------------------------------------------------------------------------
# sec-bit `getToken-anyone`. Three addresses in cve_v1, three byte-identical bodies:
#
#     function getToken(uint256 _value) returns (bool success){
#         uint newTokens = _value;
#         balances[msg.sender] = balances[msg.sender] + newTokens;
#     }
#
# MECHANISM: an externally reachable, unguarded function CREDITS a balance-like mapping by an amount
# taken from a PARAMETER, and the body pays nothing for it. Tokens out of nothing, for whoever calls.
#
# `is_guarded` IS consulted here, the opposite of ACC_V12_SPEND_NO_ALLOW, and the two are not
# inconsistent. There the defect is exercising authority over someone else's property, which a
# modifier makes worse; here sec-bit's slug says "-anyone" and the defect is that no authority is
# required at all. An owner-only mint is ACC_MINT's business (acc_v2.py:560) and the centralization
# reading of AccessControl, which acc_v11.py settled a rule must not fire on.
#
# A body carrying `_mint(` or a totalSupply write abstains: that is literally ACC_MINT's shape, and
# staying off it keeps this rule's contribution marginal rather than a second anchor on the same line.
#
# There is no Slither detector for this; the practical check in the audit literature is "a public or
# external function that calls _mint or writes balances with no modifier or role check", and the one
# finding that was judged INVALID there was an exposed internal _mint, i.e. one with a caller that
# could have checked. Hence the visibility condition, and hence the cost conditions below - an
# auditor's test faucet is not a finding either, and 23 of the 29 fires on DAppSCAN are exactly that.
#
# THE COST CONDITIONS are where the first version of this predicate was wrong, three times over, each
# found by reading its fires on DAppSCAN:
#   TDTT.transfer                debits through a HELPER CALL, `subFromBalance(msg.sender, _value)`
#   DODOMigrationBSC.lock        pays by `claimTokens(token, msg.sender, address(this), amount)`
#   AnyswapV4ERC20.transferAndCall  debits as `balanceOf[msg.sender] = balance - value`, which
#                                neither `-=` nor `sub(` matches
# The answer to all three is to state the mechanism at full strength: the body must do NOTHING BUT
# credit. Any call that is not a check, an event, a cast or SafeMath add/mul/div is work, and work
# can be the payment. That took DAppSCAN from 53 fires to 29 and the examined-clean corpus to 0.
FREE_BAL = re.compile(r'^_?(?:balances?|balanceOf|tokenBalance\w*|_balances?|credits?|deposits?)$', re.I)
_FREE_COST = re.compile(r'\bmsg\s*\.\s*value\b'                                  # paid in ether
                        r'|\becrecover\s*\(|\bkeccak256\s*\(|\bsha3\s*\(|\bsha256\s*\('
                        r'|(?i:merkle|signature)'                                # proof of entitlement
                        r'|\b_?mint\w*\s*\('                                     # ACC_MINT's shape
                        r'|\b(?:_?totalSupply|_?supply)\w*\s*(?:\+=|=)')         # ACC_MINT's shape
_FREE_DEBIT = re.compile(r'-=|\w*[Ss]ub\s*\(|\.\s*sub\s*\(')
_FREE_ONCE = re.compile(r'(?:require|assert|if)\s*\([^;{]{0,160}?'
                        r'(?i:claimed|redeemed|minted|used|paid|whitelist|allowed|eligible|nonce|once|init)')
# An event call in pre-0.4.21 code is indistinguishable from a function call, so the uppercase-initial
# convention stands in for `emit`. A capitalised helper would be let through; that is the known cost
# of reading events without an AST, and it is recorded rather than hidden.
_FREE_CALL = re.compile(r'(?<![\w.])([A-Za-z_]\w*)\s*\(|\.\s*([A-Za-z_]\w*)\s*\(')
_FREE_OK_BARE = re.compile(r'^(?:require|assert|revert|emit|if|for|while|return'
                           r'|u?int\d*|address|bool|bytes\d*|string|payable|[A-Z]\w*)$')
_FREE_OK_MEMBER = re.compile(r'^(?:add|mul|div)$')


def _free_bal_maps(text):
    return {m.group(1) for m in re.finditer(r'\b([A-Za-z_]\w*)\s*\[', text) if FREE_BAL.match(m.group(1))}


def _param_derived(text, pnames):
    """locals whose value comes from a parameter: `uint newTokens = _value;` -> {newTokens}"""
    out = set(pnames)
    for _ in range(3):                                    # transitive, bounded
        grew = False
        for m in re.finditer(r'\b(?:u?int\w*|var)\s+([A-Za-z_]\w*)\s*=\s*([^;]+);', text):
            if m.group(1) in out:
                continue
            if any(re.search(r'\b' + re.escape(p) + r'\b', m.group(2)) for p in out):
                out.add(m.group(1))
                grew = True
        if not grew:
            break
    return out


def _free_credit_pos(text, name, bals, srcs):
    """-> offset of a credit to <bal>[name] whose delta comes from a parameter. -1 if none."""
    n = re.escape(name)
    for b in bals:
        idx = re.escape(b) + r'\s*\[\s*' + n + r'\s*\]'
        for m in re.finditer(idx + r'\s*(?:\+=\s*([^;]+)|=\s*(?:' + idx + r'\s*\+\s*([^;]+)'
                             r'|\w*[Aa]dd\s*\(\s*' + idx + r'\s*,\s*([^)]+)'
                             r'|' + idx + r'\s*\.\s*add\s*\(\s*([^)]+)))', text):
            delta = next((g for g in m.groups() if g), '')
            if any(re.search(r'\b' + re.escape(s) + r'\b', delta) for s in srcs):
                return m.start()
    return -1


def _rhs_debit(text, bals):
    """`bal[x] = <something minus something>` - a debit that -= and sub( both miss."""
    for b in bals:
        for m in re.finditer(re.escape(b) + r'\s*\[[^\]\n]*\]\s*=\s*([^;]+)', text):
            if '-' in m.group(1):
                return True
    return False


def _free_credit(decl, rest, body):
    if is_guarded(body, default_public=True):
        return False
    if _FREE_COST.search(rest) or _FREE_DEBIT.search(rest) or _FREE_ONCE.search(rest):
        return False
    for m in _FREE_CALL.finditer(rest):
        if m.group(1) and not _FREE_OK_BARE.match(m.group(1)):
            return False
        if m.group(2) and not _FREE_OK_MEMBER.match(m.group(2)):
            return False
    bals = _free_bal_maps(rest)
    if not bals or _rhs_debit(rest, bals):
        return False
    pars = params_of(decl)
    pnames = {n for _t, n in pars}
    if not pnames:
        return False
    srcs = _param_derived(rest, pnames)
    for t in ['msg.sender'] + [n for ty, n in pars if ty.startswith('address')]:
        if _free_credit_pos(rest, t, bals, srcs) >= 0:
            return True
    return False


def _free_credit_anchor(decl, rest):
    bals = _free_bal_maps(rest)
    pars = params_of(decl)
    srcs = _param_derived(rest, {n for _t, n in pars})
    for t in ['msg.sender'] + [n for ty, n in pars if ty.startswith('address')]:
        off = _free_credit_pos(rest, t, bals, srcs)
        if off >= 0:
            return off
    return -1


# --- ACC_V12_VERIFY_REVERSED ---------------------------------------------------------------------
# sec-bit A10 verify-reverse-in-transferFrom, CVE-2018-10468. sec-bit's own definition: "The
# developer wrote the opposite comparing sign when checking `allowance` in transferFrom(), thus
# there would be an overflow or anyone could transfer out balances of any accounts."
#
# Their two canonical bad shapes are the two contexts this rule has to tell apart:
#
#   bad 1   if ( allowed[from][msg.sender] >= value ) return false;     <- REJECT branch, wrong sign
#   bad 2   bool sufficientAllowance = allowance <= _value;             <- GATE, wrong sign
#           if (sufficientFunds && sufficientAllowance && !overflowed) { ...debit... }
#
# and their good code 1 is `require( allowed[from][msg.sender] >= value );`. So the SIGN decides
# nothing on its own: `>=` is correct in a gate and the bug in a reject branch. The predicate pairs
# every comparison with the control flow it governs and asks one question:
#
#     does the debit happen on the branch where the balance or allowance is INSUFFICIENT?
#
# Three false-positive families, each found by reading its fires rather than by guessing, and each
# the reason for one piece of the implementation below:
#
#   SoarCoin.transferFrom          a regex that only accepts word characters, dots and brackets
#     (the `>=` good code)         starts the left operand of `balances[_to] + _value > balances[_to]`
#                                  at `_value`, so the ERC20 overflow idiom reads as "amount greater
#                                  than balance" in a gate. Operands are now walked out to the
#                                  nearest expression boundary instead.
#   bitqy.transferFrom             `if ((a < b) || (c < d)) return false;` - looking for "the first
#                                  ) after the comparison" finds the one closing the FIRST group and
#                                  reads the rest of the condition as the branch. The governing `if`
#                                  is now found by matching its own parens.
#   NeterContract (3 functions)    `if (balances[_from] < _amount) { return 55; }` - an error-code
#                                  convention that a `return false|revert|throw` pattern misses. The
#                                  context is now decided by whether the branch contains the DEBIT,
#                                  not by what it returns.
#   SynthetixDebtShare             a view function comparing `balances[account][i].periodId <=
#     .balanceOfOnPeriod           periodId`. There is no fallback to "any uint parameter" any more:
#                                  a body that debits nothing cannot exhibit this mechanism.
VR_BAL = re.compile(r'^_?(?:balances?|balanceOf|_balances?|tokenBalance\w*)$', re.I)
VR_ALLOW = re.compile(r'allow|approv', re.I)
_VR_REJECT = re.compile(r'^\s*\{?\s*(?:return\s+false\s*;|return\s*;|revert\s*\([^;]*\)\s*;|throw\s*;)')
_VR_FLIP = {'<': '>', '>': '<', '<=': '>=', '>=': '<=', '==': '==', '!=': '!='}
# "the check passes when there IS enough": the only correct polarity for a gate
_VR_ENOUGH = ('>=', '>')


def _vr_srcs(text, pnames):
    """-> set of textual expressions that denote an available balance or allowance.

    A bare mapping index on a parameter, and any local assigned from one. Bare only: an additive
    expression is not an available amount, which is what keeps the rule off the ERC20 overflow idiom
    `balances[_to] + _value > balances[_to]`.
    """
    out = set()
    for m in re.finditer(r'\b([A-Za-z_]\w*)\s*\[\s*([A-Za-z_]\w*)\s*\]'
                         r'((?:\s*\[[^\]\n]*\]|\s*\.\s*\w+)*)', text):
        nm, key, tail = m.group(1), m.group(2), m.group(3)
        if key not in pnames:
            continue
        if VR_BAL.match(nm) or VR_ALLOW.search(nm):
            out.add(re.sub(r'\s+', '', m.group(0)))
    locs = {}
    for m in re.finditer(r'\b(?:u?int\w*|var|bool)\s+([A-Za-z_]\w*)\s*=\s*([^;]+);', text):
        rhs = re.sub(r'\s+', '', m.group(2))
        if rhs in out:
            locs[m.group(1)] = rhs
    out |= set(locs)
    return out


def _vr_debits(text, pnames):
    """-> (amount parameters actually subtracted from a balance, offsets of those statements).

    There is NO fallback to "any uint parameter". The mechanism is about the branch on which a DEBIT
    happens, so a body that debits nothing cannot exhibit it. Without this, SynthetixDebtShare's
    `balanceOfOnPeriod` - a view function comparing `balances[account][i].periodId <= periodId` -
    was a fire of the second version of this predicate.
    """
    amts, offs = set(), []
    for m in re.finditer(r'\b([A-Za-z_]\w*)\s*\[\s*([A-Za-z_]\w*)\s*\]'
                         r'(?:\s*\[[^\]\n]*\])?\s*(?:-=\s*([A-Za-z_]\w*)'
                         r'|=\s*\w*[Ss]ub\s*\([^,]+,\s*([A-Za-z_]\w*)\s*\))', text):
        nm, key = m.group(1), m.group(2)
        if key not in pnames or not (VR_BAL.match(nm) or VR_ALLOW.search(nm)):
            continue
        a = m.group(3) or m.group(4)
        if a in pnames:
            amts.add(a)
            offs.append(m.start())
    return amts, offs


_VR_BOUND = ('&&', '||')
_VR_BOUND1 = set('();{},=!?:')


def _vr_operand_left(text, i):
    """the full operand that ends at text[:i], walked back to the nearest expression boundary."""
    j = i
    depth = 0
    while j > 0:
        c = text[j - 1]
        if c in ')]':
            depth += 1
        elif c in '([':
            if depth == 0:
                break
            depth -= 1
        elif depth == 0:
            if c in _VR_BOUND1 or text[max(0, j - 2):j] in _VR_BOUND:
                break
        j -= 1
    return text[j:i]


def _vr_operand_right(text, i):
    """the full operand that starts at text[i:]."""
    j = i
    depth = 0
    while j < len(text):
        c = text[j]
        if c in '([':
            depth += 1
        elif c in ')]':
            if depth == 0:
                break
            depth -= 1
        elif depth == 0:
            if c in _VR_BOUND1 or text[j:j + 2] in _VR_BOUND:
                break
        j += 1
    return text[i:j]


def _vr_comparisons(text):
    """-> [(op_start, left, op, right)] with FULL operands.

    Operands are taken out to the nearest boundary, not matched by a regex that can stop inside an
    expression. The ERC20 overflow idiom is why: in `balances[_to] + _value > balances[_to]` a
    regex that only accepts word characters, dots and brackets starts the left operand at `_value`,
    and the comparison then reads `_value > balances[_to]`, i.e. "amount greater than balance" in a
    gate - which is exactly the shape this rule fires on. SoarCoin, whose transferFrom is sec-bit's
    own GOOD code, was a false positive of the first version for precisely that reason.
    """
    out = []
    for m in re.finditer(r'(<=|>=|<|>)', text):
        if text[m.start() - 1:m.start()] in '<>=!' or text[m.end():m.end() + 1] == '=':
            continue                                   # <<, >>, ==, !=, <=/>= already matched
        raw_left = _vr_operand_left(text, m.start())
        left = re.sub(r'\s+', '', raw_left)
        right = re.sub(r'\s+', '', _vr_operand_right(text, m.end()))
        if left and right:
            out.append((m.start(), m.start() - len(raw_left), left, m.group(1), right))
    return out


def _vr_governing_if(text, pos):
    """-> (branch_text, cond_start) for the innermost `if (...)` whose condition contains `pos`.

    The second version looked for "the first ) at depth <= 0 after the comparison", which inside
    `if ((a < b) || (c < d)) return false;` finds the paren that closes the FIRST group and reads
    ` || (c < d)) return false;` as the branch. bitqy's transferFrom, whose signs are all correct,
    fired because of that.
    """
    best = None
    for m in re.finditer(r'\bif\s*\(', text):
        i = m.end() - 1
        d, j = 0, i
        while j < len(text):
            if text[j] == '(':
                d += 1
            elif text[j] == ')':
                d -= 1
                if d == 0:
                    break
            j += 1
        if j >= len(text):
            continue
        if m.start() < pos < j and (best is None or m.start() > best[1]):
            k = j + 1
            while k < len(text) and text[k] in ' \t\r\n':
                k += 1
            if k < len(text) and text[k] == '{':
                d2, e = 0, k
                while e < len(text):
                    if text[e] == '{':
                        d2 += 1
                    elif text[e] == '}':
                        d2 -= 1
                        if d2 == 0:
                            break
                    e += 1
                branch = text[k:e + 1]
            else:
                e = text.find(';', k)
                branch = text[k:(e + 1) if e >= 0 else len(text)]
            best = (branch, m.start())
    return best


def _vr_stmt_after(text, pos):
    """the statement that follows the if-condition whose comparison sits at `pos`."""
    i = text.find(')', pos)
    while i >= 0:
        # the close paren that ends the `if (` condition: the first one at depth 0 going right
        head = text[max(0, pos - 400):pos]
        j = head.rfind('if')
        depth = text[pos:i].count('(') - text[pos:i].count(')')
        if depth <= 0 and j >= 0:
            return text[i + 1:i + 120]
        i = text.find(')', i + 1)
    return ''


def _vr_context(text, pos, debit_offs):
    """-> 'gate' | 'reject' | None for the comparison at `pos`.

    gate   = the code reaches the debit only when the comparison HOLDS
    reject = the branch taken when it holds exits before the debit

    Decided by whether the governing if-branch contains the debit, not by the value returned:
    NeterContract writes `if (balances[_from] < _amount) { return 55; }`, an error-code convention
    that a `return false|revert|throw` pattern does not match, and all three of its correct checks
    were fires of the second version because of it.
    """
    head = text[max(0, pos - 300):pos]
    if re.search(r'\b(?:require|assert)\s*\([^;{]*$', head):
        return 'gate'
    g = _vr_governing_if(text, pos)
    if g is None:
        return None
    branch, _cs = g
    if any(text[o:o + 60] and text[o:o + 60] in branch for o in debit_offs):
        return 'gate'
    if re.search(r'\b(?:return|revert|throw|continue)\b', branch):
        return 'reject'
    return None


def _vr_reversed_check(decl, rest, body, want_pos=False):
    """-> True/offset of the comparison whose branch admits insufficiency, else False/-1."""
    no = -1 if want_pos else False
    if VIS_CLOSED.search(decl):
        return no
    pars = params_of(decl)
    pnames = {n for _t, n in pars}
    srcs = _vr_srcs(rest, pnames)
    if not srcs:
        return no
    amts, debit_offs = _vr_debits(rest, pnames)
    if not amts:
        return no
    for pos, lstart, left, op, right in _vr_comparisons(rest):
        if left in srcs and right in amts:
            s_op = op
        elif right in srcs and left in amts:
            s_op = _VR_FLIP[op]                       # normalise to `source <op> amount`
        else:
            continue
        ctx = _vr_context(rest, pos, debit_offs)
        if ctx is None:
            # assigned to a local? then the local's use decides
            m = re.search(r'\bbool\s+([A-Za-z_]\w*)\s*=\s*$', rest[max(0, lstart - 80):lstart])
            if not m:
                continue
            loc = m.group(1)
            neg = bool(re.search(r'!\s*' + re.escape(loc) + r'\b', rest))
            use = None
            for um in re.finditer(r'(?<![\w!])' + re.escape(loc) + r'\b', rest[pos:]):
                u = pos + um.end()
                c = _vr_context(rest, u, debit_offs)
                if c:
                    use = c
                    break
            if use is None or neg:
                continue
            ctx = use
        if ctx == 'gate' and s_op not in _VR_ENOUGH:
            return lstart if want_pos else True    # passes when there is NOT enough
        if ctx == 'reject' and s_op in _VR_ENOUGH:
            return lstart if want_pos else True    # rejects when there IS enough
    return no


def _verify_reversed(decl, rest, body):
    return bool(_vr_reversed_check(decl, rest, body))


def _verify_reversed_anchor(decl, rest, body):
    return _vr_reversed_check(decl, rest, body, want_pos=True)


# --- ACC_V12_NAMED_CONSTRUCTOR -------------------------------------------------------------------
# sec-bit A22 `constructor-mistyping`. A function literally named `constructor`:
#
#     pragma solidity ^0.4.7;
#     contract MDOT is StandardToken {
#         function constructor() public {                 // anyone, any number of times
#             totalSupply = 5000000000000;
#             balances[0xbfC729007CE9CBBE54132Fb9BFa097D80AAC791C] = 5000000000000;
#         }
#     }
#
# `constructor` was not a keyword before 0.4.22, so this is an ordinary public function and the
# contract has no constructor at all. solc 0.5.0 turned it into an error, and its message is the
# whole mechanism in one sentence:
#
#     Error: This function is named "constructor" but is not the constructor of the contract. If you
#     intend this to be a constructor, use "constructor(...) { ... }" without the "function" keyword.
#
# NO ERA GATE IS NEEDED, and that was measured rather than remembered: compiling
# `function constructor() public { owner = msg.sender; }` with the solc versions installed here gives
#
#     0.4.15 compiles   0.4.21 compiles   0.4.22 compiles   0.4.26 compiles   0.5.0 REJECTED
#
# so a body that compiled and declares a function of that name is pre-0.5 by construction, and in
# every pre-0.5 version the function is an ordinary one - never the constructor. This is the same
# self-evidencing argument as `is_guarded(default_public=True)`: the code could not exist otherwise.
#
# This also CORRECTS this project's own earlier conclusion. Ledger G26 said the constructor family
# needs the enclosing contract name, because the body of a real constructor and of a failed one are
# character-for-character the same. That is true of A14 `constructor-case-insensitive`, where the
# evidence is `function owned()` inside `contract Owned` - but not of A22, where the NAME alone is
# decisive and `_detect_v11`'s existing body-only interface is enough. The interface change is
# therefore still not needed, and is still not made.
#
# A state write is required so the claim stays "exploitable" rather than merely "mistyped": both cve_v1
# cases write accounting state (MDOT sets totalSupply and a balance; MultiSigTokenWallet sets owners,
# isOwner and required). is_guarded is consulted: `function constructor() onlyOwner` cannot be taken
# over by a caller, and with no real constructor there is no owner to pass it either.
#
# Known limitation, stated rather than discovered later: a contract literally named `constructor`
# would make `function constructor()` the real constructor pre-0.5, and this rule would be wrong on
# it. Checked, not assumed - no contract of that name exists in cve_sources, cve_neg_sources,
# Salzano, DAppSCAN or SmartBugs-curated; the one case-insensitive grep hit in the clean corpus is
# the words "Contract constructor" inside a comment, and the analyser blanks comments before the
# rules run.
_CTOR_NAMED = re.compile(r'\bfunction\s+constructor\s*\(')


def _named_constructor(decl, rest, body):
    if not _CTOR_NAMED.search(decl) or is_guarded(body, default_public=True):
        return False
    return bool(ANY_W.search(rest))


RULES = (('ACC_V12_RECV_WRITES', _recv_writes),
         ('ACC_V12_OPEN_INIT', _open_init),
         ('ACC_V12_ECRECOVER_ZERO', _ecrecover_zero),
         ('ACC_V12_SPEND_NO_ALLOW', _spend_no_allow),
         ('ACC_V12_ALLOW_UNCHECKED_SUB', _allow_unchecked_sub),
         ('ACC_V12_FREE_CREDIT', _free_credit),
         ('ACC_V12_VERIFY_REVERSED', _verify_reversed),
         ('ACC_V12_NAMED_CONSTRUCTOR', _named_constructor))

# ACC_V12_ALLOW_UNCHECKED_SUB is unexploitable from solc 0.8, where the unchecked decrement it looks
# for reverts instead of wrapping. The body alone cannot see the pragma, so the gate lives in
# vulnerability_analyzer._detect_v11 next to the existing int_v13 one; ERA_PRE08_PIDS is the per-pid
# form of int_v13's module-wide ERA_PRE08_ONLY, because the other rules in this module are era-free.
ERA_PRE08_PIDS = frozenset({'ACC_V12_ALLOW_UNCHECKED_SUB'})

# ACC_V12_ECRECOVER_ZERO, measured before it was kept:
#
#   corpus                       functions   fires   TP(AccessControl)     rate      lift
#   cve_v1 CVE-listed  (dev)        18809      20      20 of 20          0.00106   131.2
#   cve_v1 examined-clean           22369      60      - (unlabelled)    0.00268      -
#   Salzano            (test)       39654       8       0                0.00020      -
#   DAppSCAN           (test)      172800      25       0                0.00014      -
#   SmartBugs                         936       0       0                0.00000      -
#
# It is kept under the SECOND clause of the criterion written in acc_v11.py before this rule existed
# - "near-zero fpr and a lift above 50 on dev" - at fpr 0.0012 and lift 131.2. ACC_V12_OPEN_INIT was
# rejected under the same sentence because its dev lift was 36.0, below the bar, on one case from one
# audit directory. This rule's dev evidence is 20 gold functions in 10 distinct contracts whose
# mechanism carries a CVE number, and in that corpus it fires on no function that is not gold.
#
# The two zeros are recorded as zeros and they are the weak part of the case. They are not a
# refutation: of 1510 annotated Salzano files only 6 contain `ecrecover` at all and none of those is
# AccessControl-annotated, and DAppSCAN's two overlapping spans are annotated TOD. Both benchmarks
# are near-empty of annotated signature-verification code, so they cannot currently test this
# mechanism - the same "cannot test" that ACC_V12_OPEN_INIT was given, which is why the decision here
# rests on the lift clause and not on an argument about absence.
#
# What the 25 DAppSCAN and 8 Salzano fires are: EIP-2612 `permit` and EIP-1271 `isValidSignature`
# bodies, plus the EtherDelta `trade`/`availableVolume` family. Read by hand, they are real instances
# of the missing zero rejection - Uniswap V2's permit carries
# `require(recoveredAddress != address(0) && recoveredAddress == owner)` precisely for this - and
# whether each is exploitable turns on whether address(0) can hold a balance in that contract, which
# is not something this rule claims to decide.
# ACC_V12_SPEND_NO_ALLOW / ACC_V12_ALLOW_UNCHECKED_SUB, measured before the keep decision:
#
#   corpus                     functions   fires   TP(AccessControl)    rate      lift
#   S1  cve_v1 CVE-listed (dev)    16453      41      16 of 128        0.00250    50.2
#   S1  cve_v1 examined-clean      18560       3      - (unlabelled)   0.00016      -
#   S1  Salzano         (test)     39654       8       0               0.00020      -
#   S1  DAppSCAN        (test)    157377   11 (1 new anchor)  0        0.00007      -
#   S1  SmartBugs                   864       0       0               0.00000      -
#   S2  cve_v1 CVE-listed (dev)    16453       4       4 of 128        0.00024   128.5
#   S2  cve_v1 examined-clean      18560       0       -               0.00000      -
#   S2  Salzano / DAppSCAN / SmartBugs    2 / 1 / 0 new false anchors, 0 TP
#
# S1 is kept. 16 of its 41 dev fires are gold; of the 16, SIX carry no AccessControl anchor at all
# today (all six zero_fee_transaction, sec-bit C1 / CVE-2018-1000203) and those six are what it buys.
# Its plain dev lift is 50.2 against the bar of 50 written in acc_v11.py, which is too thin a margin
# to decide on, so the decision rests on the marginal numbers from the full A/B below and on the
# other 25 dev fires having been READ: every one is the same mechanism under another name
# (com_fee_transaction x5 in the same Soarcoin-family contracts, transferFromAdmin, transferFromSystem,
# settlvlement, tokenTransfer, _fulfillPayment - each an owner or relay moving a holder's balance),
# and all 3 fires on the examined-clean corpus were read too (Talentum.ForceCoinTransfer onlyOwner,
# NeterContract.transferViaProxy, a Token.transfer(from,to,...) onlyToken). Not one is a case where
# the predicate misread the code. That is not a claim that those 28 are vulnerabilities - this
# project does not treat "no CVE filed" as a certain negative in either direction - it is the reason
# the lift denominator is what it is.
#
# S2 is REJECTED, on its marginal number rather than its lift. All 4 of its dev TPs are the sec-bit
# A18 allowAnyone family (VRToken, BAI20, EduCoin, PDAToken, four byte-identical bodies), and ALL
# FOUR already carry an AccessControl anchor from ACC_V10_FROM on the SAME LINE. So it adds no
# function that was not already anchored - mlift 0 - while it would add 3 false anchors on the two
# test benchmarks. A true positive on an already anchored function is absorbed by production dedupe
# and a false positive is not; that is the rule this project adopted after INT_V13_RET_ARITH probed
# at lift 5.1 and shipped at 0.1, and it applies here even though the lift is 128.5. The code and the
# era gate stay, measured and documented, for the first corpus where the A18 shape is NOT already
# covered by ACC_V10_FROM.
# ACC_V12_FREE_CREDIT, measured before the keep decision:
#
#   corpus                       functions   fires   TP(AccessControl)   rate      lift   new false anchors
#   cve_v1 CVE-listed  (dev)        16453       5       3 of 128        0.00030    77.1    -
#   cve_v1 examined-clean           18560       0       -               0.00000      -     -
#   Salzano            (test)       33152       3       0               0.00009      -     3
#   DAppSCAN           (test)      155896      29       0               0.00019      -     0 dev / 0 hold
#   SmartBugs-curated                 854       0       0               0.00000      -     0
#
# Kept under the second clause of acc_v11.py's criterion - near-zero fpr and a lift above 50 on dev -
# at fpr 0.0003 and lift 77.1, with more margin than ACC_V12_SPEND_NO_ALLOW had. All 3 of its dev
# true positives carry NO AccessControl anchor today, so all 3 are marginal; `INT_011` fires on their
# `balances[msg.sender] + newTokens` because the addition is unguarded, which is a correct IntegerOU
# anchor for the wrong defect.
#
# Its 2 non-gold dev fires were read: both are `mintTo(address _to, uint256 _value) public` with
# `balances[_to] += _value` and no guard, in MiCarsToken and SetherToken - the same defect as
# getToken under another name, where the gold names a different function. MiCarsToken's body carries
# the comment "// Abort if not in Operational state." above the credit and no code to do it.
#
# The 29 DAppSCAN fires were read too: 23 are in files named Mock*/Test*/*Mockup/WETH9Mocked, and the
# other 6 are `MintableERC20.mint` and `DSToken.allocateTo`, the second of which carries the comment
# "Arbitrarily adds tokens to any account". They are all true instances of the mechanism, in test
# faucets rather than production paths, and in the measured span set they add 0 new false anchors.
# The honest statement is that on modern audited code this shape survives only where it is
# deliberate, which is why the rule is cheap there and why its recall value is confined to 2017-18
# token contracts.
# ACC_V12_VERIFY_REVERSED, measured before the keep decision:
#
#   corpus                       functions   fires   TP(AccessControl)   rate      lift   new false anchors
#   cve_v1 CVE-listed  (dev)        16453      79      76 of 128        0.00480   123.7    -
#   cve_v1 examined-clean           18560       0       -               0.00000      -     -
#   Salzano            (test)       33152       5       0               0.00015      -     1
#   DAppSCAN           (test)      155896       0       0               0.00000      -     0 dev / 0 hold
#   SmartBugs-curated                 854       0       0               0.00000      -     0
#
# Kept: lift 123.7, and 0 fires on the examined-clean corpus and on DAppSCAN. The number that makes
# the case is not the lift but the FAMILY recall: of the 78 addresses sec-bit lists under A10 that
# this corpus holds, it fires on the annotated function of **76**. A predicate written from 3 bodies
# that covers 76 of 78 is describing sec-bit's class, not those 3 bodies.
#
# Its 3 non-gold dev fires were read, and all three are real A10 instances that sec-bit does NOT
# list under A10, in contracts it already lists for another bug: RemiCoin and RoyalClassicCoin
# (`if (allowed[from][msg.sender] >= value) return false;`, listed under totalsupply-overflow) and
# FansChainToken (`require (_value > allowance[_from][msg.sender]);`, listed under
# constructor-case-insensitive). Both shapes are literally sec-bit's own "bad code 1".
#
# The 2 A10 addresses it does NOT fire on are both worth stating:
#
#   0xcda0f7d68e XmasToken   reversed, but in the OVERFLOW check, not the balance or allowance one:
#                            `bool overflowed = balances[_to] + _value > balances[_to];` - which is
#                            true when the addition does NOT overflow - and then
#                            `if (sufficientFunds && sufficientAllowance && !overflowed)`. The gate
#                            therefore requires an overflow. The balance and allowance signs are
#                            correct. This sub-shape is deliberately not covered: adding it would
#                            gain 0 marginal L1 here (the pair already carries an anchor) and the
#                            rule stays one mechanism wide.
#   0xd65960facb SoarCoin    has no reversed comparison anywhere. Its transferFrom is
#                            `if (balances[_from] >= _amount && allowed[_from][msg.sender] >= _amount
#                            && _amount > 0 && balances[_to] + _amount > balances[_to])`, which is
#                            sec-bit's own "good code 1". Verified source from Etherscan for that
#                            address, compiler 0.4.16, one transferFrom definition. A FALSE LABEL in
#                            the reference dataset - see ROOTCAUSE_LEDGER G30.
# ACC_V12_NAMED_CONSTRUCTOR, measured before the keep decision:
#
#   corpus                     functions   fires   TP   rate      lift    new false anchors
#   cve_v1 CVE-listed  (dev)      16453       3     3   0.00018   128.5    -
#   cve_v1 examined-clean         18560       0     -   0.00000     -      -
#   Salzano            (test)     33152       0     0   0.00000     -      0
#   DAppSCAN           (test)    155896       0     0   0.00000     -      0 dev / 0 hold
#   SmartBugs-curated               854       0     0   0.00000     -      0
#
# Kept: lift 128.5 at fpr 0.00018, and not one fire outside the gold rows anywhere. The reason the
# zeros are so flat is structural rather than lucky - `function constructor(` occurs 3 times in
# cve_sources and 0 times in the examined-clean corpus, Salzano, DAppSCAN and SmartBugs-curated - and
# that is also why those zeros are NOT evidence of generalisation. They say the shape does not occur
# there, not that the rule would be right if it did. Its 3 dev fires are the 3 gold A22 rows; 2 of
# them carry no AccessControl anchor today, so the marginal gain is 2.
KEEP = frozenset({'ACC_V12_RECV_WRITES', 'ACC_V12_ECRECOVER_ZERO', 'ACC_V12_SPEND_NO_ALLOW',
                  'ACC_V12_FREE_CREDIT', 'ACC_V12_VERIFY_REVERSED', 'ACC_V12_NAMED_CONSTRUCTOR'})

# G45/G48. ACC_V12_OPEN_INIT was rejected above for consistency, with the reason recorded as "this
# project's two benchmarks cannot currently test it. It stays as code for the first benchmark that
# can." DeFiHackLabs pre-2025 is that benchmark - 248 real thefts - and the measurement it allows is
# the first clause of acc_v11's criterion rather than the lift clause the rejection rested on:
#
#   corpus                              NEW   FP on unanchored   FP/NEW   note
#   dfhl pre-2025, victim address only    0                  3      inf   the attacked function is
#                                                                         not in the fetched source
#   dfhl pre-2025, --follow-proxy         1                  3      3.0   G45
#   (every rule this project has shipped)                        48-115
#   (TOD_V14_APPROVE_RACE)                                        30-36
#
# The one NEW is `LinearVesting.init` of the February 2024 victim: `public`, no `initializer`
# modifier, no guard, `owner = _msgSender()`. It is a theft, not an audit annotation, and it sits
# outside every dev split this project has used - which is the first clause, "scored TPs outside the
# dev split", and is what could not be satisfied before the fetcher followed the proxy.
#
# Stated against it, because the case is one case:
#   - 1 TP in 1 family. The evidence is thin and stays thin.
#   - G48's run-once exclusion (below) was written after reading THIS corpus's 14 non-attacked fires,
#     so its effect here is in-sample. Out of sample it removes 145 of 326 fires on DAppSCAN, 4 of 6
#     on the examined-clean cve corpus, 4 of 11 on Salzano and 5 of 8 on the dfhl corpus it was not
#     written from, so the distinction generalises even though the FP/NEW figure is fitted.
#   - Salzano, cve_v1 and SmartBugs-curated still cannot test it: no attacked function of this shape
#     exists in any of them. It fires 0, 2 and 2 times there respectively - pure cost, recorded.
# KEPT. Set RULES_ACC_V12_OPEN_INIT=0 to take it back out and reproduce the pre-G48 numbers.
if _os.environ.get('RULES_ACC_V12_OPEN_INIT', '1') == '1':
    KEEP = KEEP | {'ACC_V12_OPEN_INIT'}


def fires(body):
    decl, rest = split_decl(body)
    out = set()
    for pid, fn in RULES:
        try:
            if fn(decl, rest, body):
                out.add(pid)
        except Exception:
            pass
    return out


def fires_kept(body):
    return fires(body) & KEEP


def anchors(body):
    kept = fires_kept(body)
    if not kept:
        return []
    decl, rest = split_decl(body)
    out = []
    if 'ACC_V12_ECRECOVER_ZERO' in kept:
        m = re.search(r'\becrecover\s*\(', rest)      # the recovery call itself is the anchor line
        out.append(('ACC_V12_ECRECOVER_ZERO',
                    body.count('\n', 0, len(decl) + (m.start() if m else 0))))
    if 'ACC_V12_NAMED_CONSTRUCTOR' in kept:
        # the name is the defect, so the declaration is the anchor
        out.append(('ACC_V12_NAMED_CONSTRUCTOR', 0))
    if 'ACC_V12_VERIFY_REVERSED' in kept:
        off = _verify_reversed_anchor(decl, rest, body)
        # the comparison with the wrong sign is the anchor
        out.append(('ACC_V12_VERIFY_REVERSED', body.count('\n', 0, len(decl) + (off if off >= 0 else 0))))
    if 'ACC_V12_FREE_CREDIT' in kept:
        off = _free_credit_anchor(decl, rest)
        # the credit itself is the anchor: the statement that creates value out of nothing
        out.append(('ACC_V12_FREE_CREDIT', body.count('\n', 0, len(decl) + (off if off >= 0 else 0))))
    for pid in ('ACC_V12_SPEND_NO_ALLOW', 'ACC_V12_ALLOW_UNCHECKED_SUB'):
        if pid not in kept:
            continue
        victim = _spend_victim(decl, rest, 'S2' if pid.endswith('SUB') else 'S1')
        off = _debit_pos(rest, victim, _bal_maps(rest)) if victim else -1
        # the debit of the third party's balance is the anchor: it is the statement that spends
        # money the caller was never authorised to spend.
        out.append((pid, body.count('\n', 0, len(decl) + (off if off >= 0 else 0))))
    rest_pids = sorted(kept - {'ACC_V12_ECRECOVER_ZERO', 'ACC_V12_FREE_CREDIT',
                               'ACC_V12_SPEND_NO_ALLOW', 'ACC_V12_ALLOW_UNCHECKED_SUB',
                               'ACC_V12_VERIFY_REVERSED', 'ACC_V12_NAMED_CONSTRUCTOR'})
    if rest_pids:
        m = ANY_W.search(rest)
        ln = body.count('\n', 0, len(decl) + (m.start() if m else 0))
        out.extend((pid, ln) for pid in rest_pids)
    return out
