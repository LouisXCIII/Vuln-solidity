"""fp_suppress_v12.py - drop the anchor families that measurement says cost more than they are worth.

Behind RULES_V11, so it is reversible and the v10 baselines are untouched. Nothing here deletes rule code: the
pids still exist and still fire, they are filtered at emit time, which keeps every number in the repo's older
reports reproducible by turning the flag off.

Every decision below was checked on BOTH benchmarks. That matters: the first draft of the view veto was chosen on
DAppSCAN alone and two of its four pids turned out to be harmful on Salzano. Full working:
RESEARCH_fp_rootcause_all_labels_2026-12-08.md.

-------------------------------------------------------------------------------------------------- 1. DROP_PIDS
Four pids fail on BOTH benchmarks, so this is removal, not a veto:

  pid                     DAppSCAN        Salzano        pooled
  DOS_V10_PUSH_ADMIN      0 TP /  424     1 /  525       1 TP for   949 FP
  DOS_V10_PUSH_OTHER      2 TP /  587     0 /  144       2 TP for   731 FP
  CTU_002                12 TP / 1205     0 /   20      12 TP for 1,225 FP
  DOS_V10_TOKEN_RCV       0 TP /   95     2 /   30       2 TP for   125 FP

17 TPs against 2,998 FPs. CTU_002's root cause was read from the code: it fires on read-only calls and inside
view functions (getAmountsIn, maxCuratorFee() inside a require, getReserves(), borrowBalance) and tests neither.

NOT dropped, though their DAppSCAN numbers look just as bad: DOS_003 (1 TP / 123 FP on DAppSCAN but 37 / 93,
precision 0.285 on Salzano), DOS_005 (0 / 107 vs 77 / 95, precision 0.448) and GAS_002 (40 / 521 vs 0 / 438).
Those are not broken rules, they are two different code eras, and a veto tuned on one benchmark breaks the other.
They need an era condition instead.

--------------------------------------------------------------------------------------------- 2. VIEW_VETO_PIDS
Reading CTU_002's false positives suggested vetoing every anchor inside a view/pure function. Measured across all
nine labels BEFORE implementing, that is WRONG: 1,832 FPs sit in view functions (15.7% of FPs) but so do 146 TPs
(23.6% of TPs) - auditors do annotate view functions, because an overflow in a getter is still an overflow. So the
veto is per-pid, and only where the exchange rate holds on both benchmarks:

  pid        DAppSCAN FP:TP   Salzano FP:TP      kept?
  SEM_INT      637:33  19.3   no firings         yes
  GAS_002      180:11  16.4   94:0   free        yes
  GAS_006      106:14   7.6   91:0   free        yes
  TIME_001      97:5   19.4   61:62  1.0         NO - would lose 62 TPs to remove 61 FPs
  TIME_003     220:23   9.6   116:30 3.9         NO - marginal on Salzano
  INT_011      188:48   3.9   378:30 12.6        NO - DAppSCAN says no

Expected effect of the two sets together: about 4,100 of 24,236 FPs across both benchmarks (17%), against
17 + 58 = 75 of 619 + ... TPs. Measured for real in RESULTS_fp_suppress_v12.
"""
import re

# ============================================================================================================
# (2026-12-08, REVISION 2) The first version of these two sets was MEASURED AND REVERTED. Recorded here rather
# than quietly edited, because the error is methodological and will recur.
#
# What was shipped first: DROP {CTU_002, DOS_V10_PUSH_ADMIN, DOS_V10_PUSH_OTHER, DOS_V10_TOKEN_RCV} and
# VIEW_VETO {SEM_INT, GAS_002, GAS_006}. Measured on DAppSCAN:
#
#   class            before  after    delta
#   CallToUnknown     0.545  0.091   -0.454   <- the class was effectively destroyed
#   DoSGas            0.589  0.384   -0.205
#   IntegerOU         0.658  0.555   -0.103
#   DoS               0.500  0.417   -0.083
#   ALL               0.573  0.511   -0.062
#   (UnusedReturn, AccessControl, Reentrancy, TOD unchanged)
#
# FPs did fall, 8,194 -> 6,135 function-level (-25%), so the exchange rate looked fine. The decision was still
# wrong, and here is why: I chose the pids by comparing per-FINDING TP and FP counts, but L1 is counted per
# FUNCTION. A pid with 12 TP findings can be the ONLY anchor of its class in 12 distinct functions, so dropping
# it costs 12 L1 cases - and CallToUnknown has only 11 positives in total.
#
# Re-measured in the correct unit (functions that lose their only anchor of the class):
#
#   change                          DAppSCAN  Salzano   verdict
#   SEM_INT view veto                     16        0   revert
#   GAS_006 view veto                     14        0   revert
#   CTU_002 drop                          12        0   revert - it is that class's main anchor
#   GAS_002 view veto                     11        0   revert
#   DOS_V10_PUSH_OTHER drop                2        0   keep  (731 FP pooled)
#   DOS_V10_TOKEN_RCV drop                 0        2   keep  (125 FP pooled)
#   DOS_V10_PUSH_ADMIN drop                0        1   keep  (949 FP pooled)
#
# So three of seven survive: 5 TP functions lost against ~1,805 FPs silenced, and no class is damaged. The view
# veto is abandoned entirely - every pid it would have covered turns out to be the sole anchor for a double-digit
# number of annotated functions, which is the opposite of what the per-finding table suggested.
#
# RULE ADDED TO THE LEDGER: decide anchor removals in the unit the metric uses. For L1 that is "functions that
# would lose their only anchor of this class", never per-finding TP counts.
# ============================================================================================================
DROP_PIDS = frozenset({'DOS_V10_PUSH_ADMIN', 'DOS_V10_PUSH_OTHER', 'DOS_V10_TOKEN_RCV'})
VIEW_VETO_PIDS = frozenset()          # abandoned; see the revision note above

# ============================================================================================================
# SEM_INT: suppressed where the LANGUAGE already prevents the finding.
#
# vulnerability_analyzer.py:3627 fires SEM_INT whenever detect_arithmetic_context (:910) finds any
# BinaryOperation in + - * / % ** without _has_overflow_protection. It never checks the compiler version - but
# since Solidity 0.8.0 arithmetic REVERTS on overflow, so a bare `a + b` in 0.8 code is safe unless it sits in an
# `unchecked { }` block. INT_011 already applies that test (_is_pre_08); SEM_INT does not. It also counts `/` and
# `%`, which cannot overflow at all.
#
# Reading the 12 annotated functions a naive pragma+unchecked veto would have cost settled the design. NONE of
# them is an unchecked overflow in the 0.8 sense:
#   isValidCDP      debtValue / (10 ** cDecimals)        precision / rounding
#   sqrt            x / k                                division by zero
#   scaleToX64      PRECISION / factor                   division by zero
#   farmed          uint256(int256(balance * fpt) - c)    unsafe CAST, which 0.8 does not check
#   _find           length - 1                           underflow that reverts, i.e. a DoS, not an overflow
#   _replenish, unlock, isUsingAsCollateralOne            the same
# So the auditors annotated IntegerOU there for division, casts or unexpected reverts, and SEM_INT was right only
# by sitting in the same function. Keeping the bodies that contain division or modulo preserves most of them.
#
# Measured in the correct unit, functions that lose their only IntegerOU anchor:
#   A  pragma >= 0.8                                 952 FP /  19 TP    50:1
#   B  + no unchecked{} in the body                  835 FP /  12 TP    70:1
#   C  + no / or % in the body                       488 FP /   3 TP   163:1   <- used
#   D  + no explicit cast                            461 FP /   3 TP   154:1   (loses FP without saving TP)
# ============================================================================================================
SEM_INT_PID = 'SEM_INT'
_PRAGMA = re.compile(r'pragma\s+solidity\s+[^;]*?(\d+)\.(\d+)')
_UNCHECKED = re.compile(r'\bunchecked\s*\{')
_DIVMOD = re.compile(r'(?<![/*])/(?![/*])|%(?!=)')


def file_is_ge08(source):
    """True when the file's highest pragma is >= 0.8, i.e. arithmetic reverts on overflow by default."""
    ms = _PRAGMA.findall(source or '')
    return bool(ms) and max((int(a), int(b)) for a, b in ms) >= (0, 8)


def _sem_int_vetoed(func_source, ge08):
    if not ge08:
        return False
    body = func_source[func_source.find('{') + 1:] if '{' in func_source else func_source
    return not _UNCHECKED.search(body) and not _DIVMOD.search(body)

_VIEW = re.compile(r'\b(view|pure)\b')


def is_view_function(func_source):
    """True when the DECLARATION (everything before the first '{') carries view or pure."""
    i = func_source.find('{')
    return bool(_VIEW.search(func_source if i < 0 else func_source[:i]))


def suppress(vulns, func_source, source=''):
    """-> (kept, dropped). `vulns` is the analyzer's per-function list; each item has .pattern_id.
    `source` is the whole file, needed for the pragma test."""
    if not vulns:
        return vulns, []
    view = is_view_function(func_source)
    sem = _sem_int_vetoed(func_source, file_is_ge08(source))
    kept, dropped = [], []
    for v in vulns:
        pid = getattr(v, 'pattern_id', None)
        if pid in DROP_PIDS or (view and pid in VIEW_VETO_PIDS) or (sem and pid == SEM_INT_PID):
            dropped.append(v)
        else:
            kept.append(v)
    return kept, dropped
