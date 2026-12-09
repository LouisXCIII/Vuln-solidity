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


def _open_init(decl, rest, body):
    if not INIT.search(decl) or INIT_MOD.search(decl) or is_guarded(body):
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


RULES = (('ACC_V12_RECV_WRITES', _recv_writes),
         ('ACC_V12_OPEN_INIT', _open_init),
         ('ACC_V12_ECRECOVER_ZERO', _ecrecover_zero),
         ('ACC_V12_SPEND_NO_ALLOW', _spend_no_allow),
         ('ACC_V12_ALLOW_UNCHECKED_SUB', _allow_unchecked_sub))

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
KEEP = frozenset({'ACC_V12_RECV_WRITES', 'ACC_V12_ECRECOVER_ZERO', 'ACC_V12_SPEND_NO_ALLOW'})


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
    for pid in ('ACC_V12_SPEND_NO_ALLOW', 'ACC_V12_ALLOW_UNCHECKED_SUB'):
        if pid not in kept:
            continue
        victim = _spend_victim(decl, rest, 'S2' if pid.endswith('SUB') else 'S1')
        off = _debit_pos(rest, victim, _bal_maps(rest)) if victim else -1
        # the debit of the third party's balance is the anchor: it is the statement that spends
        # money the caller was never authorised to spend.
        out.append((pid, body.count('\n', 0, len(decl) + (off if off >= 0 else 0))))
    rest_pids = sorted(kept - {'ACC_V12_ECRECOVER_ZERO',
                               'ACC_V12_SPEND_NO_ALLOW', 'ACC_V12_ALLOW_UNCHECKED_SUB'})
    if rest_pids:
        m = ANY_W.search(rest)
        ln = body.count('\n', 0, len(decl) + (m.start() if m else 0))
        out.extend((pid, ln) for pid in rest_pids)
    return out
