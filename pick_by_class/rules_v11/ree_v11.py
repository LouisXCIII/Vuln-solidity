"""ree_v11.py - candidate Reentrancy rules, derived from the DAppSCAN *dev* split only.

Protocol. The 129 DAppSCAN Reentrancy positives were split by AUDIT directory with
md5('ree|'+audit) % 5 < 3 -> dev (75 positives, 59 audits), else hold (54 positives, 35 audits). Only the dev half
was read; the hold half and Salzano's 86 Reentrancy positives were never inspected.

What the dev split showed, in two parts.

(a) A gate in the existing detector, measured. reentrancy_v2.py:850 returns [] for the WHOLE function when any
    modifier matches LOCK_NAME_RE (nonReentrant, mutex, lock...), and :846 returns [] for any view/pure function.
    So a locked or view function emits no anchor of any kind. That accounts for 7 of the 43 dev misses (16%) and
    5 of the 41 hold misses (12%) - real, but not the main cause. It is wrong as a veto because a lock on one
    function does not stop re-entry through a different unguarded one, and a view function is exactly where
    read-only reentrancy lives.

(b) The main shape, in 6 of the 10 no-finding dev misses read: an external call on a TYPED receiver with a
    mutating method, then a write to storage after it - a plain checks-effects-interactions violation where the
    call is a token or protocol call rather than .call/.transfer:

      angel.deposit(info.pid, amount, user);        info.totalBalance = info.totalBalance.add(amount);
      pool.lpToken.safeTransfer(msg.sender, amt);   user.amount = 0; user.rewardDebt = 0;
      doTransferOut(payee, borrowAmount, false);    accountBorrows[borrower].principal = ...;

    The state write is detected as a MEMBER or INDEX assignment (x.y = / x[i] = ), which in Solidity is a storage
    write in almost every case; a bare `x = ` is skipped because it is usually a local.

These rules are text-only and carry no lock/view veto, so (a) is covered by the same code as (b).
"""
import re

from acc_v11 import split_decl

# A mutating method called on a receiver that is not a bare type cast of a constant: the receiver can be a
# parameter, a state variable, or a struct member (pool.lpToken.safeTransfer).
MUT_CALL = re.compile(r'(?<![\w.])([A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*)\s*\.\s*'
                      r'(safeTransferFrom|safeTransfer|transferFrom|transfer|send|sendValue'
                      r'|deposit|withdraw|redeem|mint|burn|claim|harvest|stake|unstake'
                      r'|borrow|repay|liquidate|swap[A-Za-z]*|execute[A-Za-z]*|notify[A-Za-z]*)\s*\(')
# An internal helper that performs the transfer (doTransferOut, _safeTransferOut, ...).
MUT_HELPER = re.compile(r'(?<![\w.])(?:_?do(?:Transfer|Send)[A-Za-z]*|_?safeTransfer[A-Za-z]*'
                        r'|_?transferOut[A-Za-z]*|_?sendValue)\s*\(')
# G63: the same mutating call on a CAST receiver, `IERC20(token).safeTransferFrom(` / `IPool(p).deposit(`. MUT_CALL
# requires an identifier right before the dot, so a cast - the commonest call form in DeFi code - never matched
# (found reading the DAppSCAN Reentrancy golds only Slither caught: LiquidityStaking.deposit, LPGauge.deposit).
# Slither's vocabulary: a high-level call is any contract-typed expression followed by .method(, cast or not.
# Type names start upper-case, so address(x).transfer / payable(x).send (2300-gas ETH sends) are not matched.
CAST_CALL = re.compile(r'(?<![\w.])([A-Z]\w*)\s*\(\s*[^()\n]{1,120}?\s*\)\s*\.\s*'
                       r'(safeTransferFrom|safeTransfer|transferFrom|transfer|send|sendValue'
                       r'|deposit|withdraw|redeem|mint|burn|claim|harvest|stake|unstake'
                       r'|borrow|repay|liquidate|swap[A-Za-z]*|execute[A-Za-z]*|notify[A-Za-z]*)\s*\(')
import os as _os
_CAST_ON = lambda: _os.environ.get('RULES_REE_CAST', '0') == '1'
TOKEN_FAM = {'safeTransferFrom', 'safeTransfer', 'transferFrom', 'transfer', 'send', 'sendValue'}
# A write to storage: a member or index assignment. `=` only (not `==`), and `+=` / `-=` too.
STATE_WRITE = re.compile(r'(?<![\w.])[A-Za-z_]\w*\s*(?:\.\s*[A-Za-z_]\w*|\[[^\]\n]{0,120}\])'
                         r'(?:\s*\.\s*[A-Za-z_]\w*|\s*\[[^\]\n]{0,120}\])*\s*(?:=(?!=)|\+=|-=)')
# A view/pure function that returns a value read through an external protocol call: read-only reentrancy surface.
IS_VIEW = re.compile(r'\b(view|pure)\b')
RO_READ = re.compile(r'\.\s*(balanceOf|totalSupply|getReserves|totalAssets|convertTo[A-Za-z]*|'
                     r'getPricePerFullShare|exchangeRate[A-Za-z]*|get_virtual_price|getVirtualPrice|'
                     r'latestAnswer|latestRoundData|price|getPrice[A-Za-z]*)\s*\(')
LOCK_DECL = re.compile(r'\b(nonReentrant|noReentran\w*|reentran\w*|mutex|lock(?:ed|TheSwap)?)\b', re.I)


# G63 (rejected, code removed): a text version of Slither's read-before/write-after condition (the
# base identifier of the post-call write occurs before the call) left rule precision unchanged
# (DAppSCAN .093 -> .101, Salzano .007 -> .008) and lost 7 TP whose read sits in an internal callee.
# Slither's check works because it is interprocedural over SlithIR; the text layer cannot see that read.


def fires(body):
    """-> set of pids. Text-only, runs on CLEANED source. No lock/view veto, by design (see the docstring)."""
    out = set()
    decl, rest = split_decl(body)
    locked = bool(LOCK_DECL.search(decl))

    if IS_VIEW.search(decl):
        if RO_READ.search(rest):
            out.add('REE_V11_RO_VIEW')
        return out          # a view function cannot write state; the CEI rules below do not apply

    # last position of a mutating external call, and whether any of them was a token transfer
    calls = [(m.end(), m.group(2)) for m in MUT_CALL.finditer(rest)]
    calls += [(m.end(), 'helper') for m in MUT_HELPER.finditer(rest)]
    if _CAST_ON():
        calls += [(m.end(), m.group(2)) for m in CAST_CALL.finditer(rest)]
    if not calls:
        return out
    first_end, kinds = min(c[0] for c in calls), {c[1] for c in calls}
    if not STATE_WRITE.search(rest[first_end:]):
        return out

    if kinds & TOKEN_FAM or 'helper' in kinds:
        out.add('REE_V11_CEI_TOKEN')
    if kinds - TOKEN_FAM - {'helper'}:
        out.add('REE_V11_CEI_PROTO')
    if locked and out:
        out.add('REE_V11_CEI_LOCKED')
    return out


# --- measured outcome -----------------------------------------------------------------------------------------
# dev 75 pos / 13,389 neg; hold 54 / 7,619; salzano 86 / 42,546. recall, lift:
#
#   rule                   dev            hold           salzano        verdict
#   REE_V11_CEI_TOKEN      .213  20.0     .130  19.0     .023   3.4     KEEP: lift 20.0 -> 19.0 across the split
#   REE_V11_CEI_PROTO      .040  10.7     .019   8.8     .000 (0/9)     KEEP: narrow, lift consistent
#   REE_V11_CEI_LOCKED     .027   8.9     .000 (0/14)    .000 (0/1)     DROP: 2 TP in total
#   REE_V11_RO_VIEW        .013   1.1     .000 (0/139)   .000 (0/73)    DROP: 1 TP for 167 FP, lift 1.1
#
# REE_V11_RO_VIEW is the honest failure here. Read-only reentrancy is invisible to the v10 detector
# (reentrancy_v2.py:846 returns [] for every view function), and the dev split does contain one such case - but
# "a view function that reads an external balance" describes most view functions in DeFi, so it carries no signal
# as a text rule. Read-only reentrancy needs the callers of the view function, which is a cross-function property.
#
# Union with the v10 anchors, keeping CEI_TOKEN + CEI_PROTO:
#
#   split          npos  L1(v10)  L1(v11only)  L1(union)  +cases   fpr v10 -> union
#   dev              75    0.427        0.240      0.520       7    0.0307 -> 0.0373
#   hold             54    0.241        0.148      0.333       5    0.0299 -> 0.0349
#   salzano_hold     86    0.791        0.023      0.802       1    0.0342 -> 0.0400
#
# +5 cases on the never-inspected hold split for +0.005 fpr. Salzano barely moves because its Reentrancy is
# textbook .call-based, which v10 already reaches (L1 0.791); the gain is specifically on token/protocol CEI
# violations in audited DApp code.
KEEP = frozenset({'REE_V11_CEI_TOKEN', 'REE_V11_CEI_PROTO'})


def fires_kept(body):
    return fires(body) & KEEP


def anchors(body):
    """-> [(pid, rel_line)] for the KEEP rules, rel_line 0-based from the start of `body`.

    The anchor line is the EXTERNAL CALL, matching where v10 anchors a reentrancy finding, not the state write.
    Comments must already be blanked by the caller, so the line numbers are those of the original source.
    """
    kept = fires(body) & KEEP
    if not kept:
        return []
    decl, rest = split_decl(body)
    off = len(decl)
    calls = [(m.end(), m.start(), m.group(2)) for m in MUT_CALL.finditer(rest)]
    calls += [(m.end(), m.start(), 'helper') for m in MUT_HELPER.finditer(rest)]
    if _CAST_ON():
        calls += [(m.end(), m.start(), m.group(2)) for m in CAST_CALL.finditer(rest)]
    if not calls:
        return []
    out = []
    for pid in sorted(kept):
        want = (lambda k: k in TOKEN_FAM or k == 'helper') if pid == 'REE_V11_CEI_TOKEN' \
            else (lambda k: k not in TOKEN_FAM and k != 'helper')
        hit = [c for c in calls if want(c[2])]
        if hit:
            out.append((pid, body.count('\n', 0, off + min(c[1] for c in hit))))
    return out
