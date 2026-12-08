"""int_v12.py - the three IntegerOU mechanisms that remain in Solidity >= 0.8, where overflow no longer does.

Why. Since 0.8.0 `a + b` reverts on overflow, so SEM_INT's "unprotected arithmetic" finding is wrong by the
language semantics in 0.8 code (fp_suppress_v12 now vetoes it there: -488 FP for -3 TP). But reading the
annotated functions that veto touches showed the auditors were flagging IntegerOU for mechanisms 0.8 does NOT
protect against:

    isValidCDP   debtValue / (10 ** cDecimals)       precision / scaling truncation
    sqrt         x / k                               division by zero
    scaleToX64   PRECISION / factor                  division by zero
    farmed       uint256(int256(balance * fpt) - c)   unsafe cast; 0.8 checks arithmetic, NOT casts
    _find        length - 1                          underflow that reverts, i.e. a DoS

The DAppSCAN *dev* split (md5('int|'+audit) % 5 < 3 -> dev, 91 positives / 49 audits; hold 64 / 43; only dev was
read) confirms the same three and adds the sign-flip shape:

    Issuer._issueSynths     debtCache().updateCachedsUSDDebt(int(amount))      unsigned -> signed cast
    Issuer._burnSynths      updateCachedsUSDDebt(-int(amountBurnt))            the same, negated
    RICEToken.lockInvestor  (amount / 8) * 10 ** uint256(decimals())           divide BEFORE multiply
    Keep3rV1Oracle.mul      require(y == 0 || (z = uint(x) * y) / y == uint(x)) a guard, so it must not fire

Each rule has an established counterpart, read as a predicate only (both are copyleft): Slither's
divide-before-multiply, and Aderyn's unsafe_casting.

Three pids so they can be measured apart, and KEEP is set only by what survives the hold split.
"""
import re

from acc_v11 import split_decl

# ---------------------------------------------------------------------------------------------- division by zero
# A divisor that is a name or an expression, not a literal and not an obvious constant. 1e18 / 10**18 / ALL_CAPS
# are excluded: a scaling constant is never zero.
_DIV = re.compile(r'(?<![/*\s])\s*/\s*(?!/|\*)\s*([A-Za-z_][\w.\[\]]*(?:\s*\(\s*\))?)')
_MOD = re.compile(r'%\s*(?!=)\s*([A-Za-z_][\w.\[\]]*)')
_CONSTISH = re.compile(r'^(?:[A-Z][A-Z0-9_]{2,}|\d|1e\d|10\s*\*\*)')


def _nonzero_guarded(name, body):
    """Is `name` tested non-zero anywhere in the body? Covers require/if/assert and the `y == 0 ||` short-circuit."""
    n = re.escape(name.split('(')[0])
    return bool(re.search(
        r'(?:require|assert|if|revert)\s*\([^;{}]{0,200}?(?<![\w.])' + n + r'(?![\w])\s*(?:!=|>)\s*0'
        r'|(?<![\w.])' + n + r'(?![\w])\s*==\s*0\s*(?:\|\||\?)'
        r'|(?:require|assert|if)\s*\([^;{}]{0,200}?0\s*<\s*(?<![\w.])' + n + r'(?![\w])'
        r'|(?<![\w.])' + n + r'(?![\w])\s*>\s*0\s*(?:&&|\))', body))


def fires_div_zero(body):
    decl, rest = split_decl(body)
    for rx in (_DIV, _MOD):
        for m in rx.finditer(rest):
            name = m.group(1).strip()
            if _CONSTISH.match(name) or name in ('e18', 'e8'):
                continue
            if not _nonzero_guarded(name, body):
                return {'INT_V12_DIV_ZERO'}
    return set()


# ------------------------------------------------------------------------------------------ divide before multiply
# Slither's divide-before-multiply, as a predicate: a multiplication applied to the result of a division. Two
# textual shapes cover the corpus: `(a / b) * c` and `a / b * c`.
_DIV_THEN_MUL = re.compile(r'/\s*[\w.\[\]()\s]{1,60}?\)\s*\*(?!\*)'          # (a / b) * c
                           r'|/\s*[\w.\[\]]{1,40}\s*\*(?!\*)')               # a / b * c
# `.div(x).mul(y)` is the SafeMath spelling of the same mistake.
_SAFEMATH_DIV_MUL = re.compile(r'\.\s*div\s*\([^;()]{0,80}\)\s*\.\s*mul\s*\(')


def fires_precision(body):
    decl, rest = split_decl(body)
    if _DIV_THEN_MUL.search(rest) or _SAFEMATH_DIV_MUL.search(rest):
        return {'INT_V12_DIV_BEFORE_MUL'}
    return set()


# ------------------------------------------------------------------------------------------------- unsafe cast
# 0.8 checks arithmetic but NOT conversions. Two shapes matter:
#   narrowing   uint128(x), int64(x), ... anything below 256 bits
#   sign flip   int(x) / int256(x) on an unsigned value, uint(x) / uint256(x) on a signed one
_NARROW = re.compile(r'(?<![\w.])(u?int(?:8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|'
                     r'136|144|152|160|168|176|184|192|200|208|216|224|232|240|248))\s*\(')
_SIGNFLIP = re.compile(r'(?<![\w.])int(?:256)?\s*\(\s*(?!-)[A-Za-z_]'       # int(unsignedThing)
                       r'|(?<![\w.])uint(?:256)?\s*\(\s*int')               # uint256(int...)
# A bounds check immediately around the cast is the documented mitigation (SafeCast does exactly this).
_BOUNDED = re.compile(r'require\s*\([^;{}]{0,200}?(?:<=?\s*type\s*\(|\bSafeCast\b|<=?\s*2\s*\*\*)')
_SAFECAST = re.compile(r'\bSafeCast\b|\.\s*to(?:Uint|Int)\d+\s*\(')


def fires_cast(body):
    decl, rest = split_decl(body)
    if _SAFECAST.search(rest):
        return set()                     # SafeCast reverts on loss: that is the fix, not the bug
    out = set()
    if _NARROW.search(rest) and not _BOUNDED.search(rest):
        out.add('INT_V12_NARROW_CAST')
    if _SIGNFLIP.search(rest) and not _BOUNDED.search(rest):
        out.add('INT_V12_SIGN_CAST')
    return out


def fires(body):
    return fires_div_zero(body) | fires_precision(body) | fires_cast(body)


# --- measured outcome: NEGATIVE as ANCHORS, though the mechanisms are real ---------------------------------
# dev 91 pos / 12,185 neg; hold 64 / 8,797; salzano 1,110 / 41,522. recall / lift:
#
#   rule                     dev          hold          salzano       verdict
#   INT_V12_SIGN_CAST        .055 / 11.0  .062 / 15.3   .002 /  1.9   lift survives dev->hold, adds 0 cases
#   INT_V12_DIV_BEFORE_MUL   .033 / 11.8  .000 /  0.0   .010 /  2.7   fails on hold (0 TP / 18 FP)
#   INT_V12_DIV_ZERO         .154 /  6.5  .062 /  2.7   .049 /  1.4   degrades; 1,414 FP on salzano
#   INT_V12_NARROW_CAST      .077 /  6.6  .047 /  2.9   .004 /  0.4   worse than chance on salzano
#
# Union with the v10 anchors, every subset tried:
#
#   KEEP                                  dev +cases   hold +cases   salzano +cases
#   all four                                      +9            +0               +3
#   {SIGN_CAST}                                   +2            +0               +0
#   {SIGN_CAST, DIV_BEFORE_MUL}                   +4            +0               +0
#
# So: +0 on both never-inspected splits, every time, while fpr rises 0.083 -> 0.104. The dev gain is overfit to
# the half that was read. KEEP stays empty.
#
# WHY, and this is the useful part: the three mechanisms ARE real - confirmed by reading the cases and by having
# established counterparts in Slither and Aderyn - but the functions carrying them ALREADY hold an INT_011 or
# SEM_INT anchor. IntegerOU's problem is not finding the region (L1 0.658); it is 38% of its misses being
# wrong-class. These rules say WHICH mechanism is present, which is discrimination, not localisation. That makes
# them candidate FEATURES for the model on the slice, not anchors - the same conclusion tod_v11 reached about the
# ERC-20 approve race.
KEEP = frozenset()


def fires_kept(body):
    return fires(body) & KEEP


def anchors(body):
    """-> [(pid, rel_line)] for the KEPT rules only, anchored at the first line that carries the shape."""
    kept = fires_kept(body)
    if not kept:
        return []
    decl, rest = split_decl(body)
    off = len(decl)
    probes = {'INT_V12_DIV_ZERO': (_DIV, _MOD), 'INT_V12_DIV_BEFORE_MUL': (_DIV_THEN_MUL, _SAFEMATH_DIV_MUL),
              'INT_V12_NARROW_CAST': (_NARROW,), 'INT_V12_SIGN_CAST': (_SIGNFLIP,)}
    out = []
    for pid in sorted(kept):
        pos = None
        for rx in probes.get(pid, ()):
            m = rx.search(rest)
            if m and (pos is None or m.start() < pos):
                pos = m.start()
        out.append((pid, body.count('\n', 0, off + (pos or 0))))
    return out
