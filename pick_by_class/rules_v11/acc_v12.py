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

from acc_v11 import split_decl, is_guarded, params_of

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


RULES = (('ACC_V12_RECV_WRITES', _recv_writes),
         ('ACC_V12_OPEN_INIT', _open_init),
         ('ACC_V12_ECRECOVER_ZERO', _ecrecover_zero))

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
KEEP = frozenset({'ACC_V12_RECV_WRITES', 'ACC_V12_ECRECOVER_ZERO'})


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
    rest_pids = sorted(kept - {'ACC_V12_ECRECOVER_ZERO'})
    if rest_pids:
        m = ANY_W.search(rest)
        ln = body.count('\n', 0, len(decl) + (m.start() if m else 0))
        out.extend((pid, ln) for pid in rest_pids)
    return out
