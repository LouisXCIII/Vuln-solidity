r"""slither_v15.py - the mechanisms Slither itself rates HIGH impact AND HIGH confidence.

WHY THESE AND NOT THE OTHERS (ROOTCAUSE_LEDGER G18)
---------------------------------------------------
Slither has 105 detectors. Split by whether they map onto this project's CL10 taxonomy and by
Slither's own confidence rating, the picture is stark:

  * 23 detectors map onto CL10. Only **7** carry CONFIDENCE = HIGH. Every reentrancy detector is
    MEDIUM (`reentrancy-eth` is HIGH impact, MEDIUM confidence), so is `timestamp`, so are all three
    unchecked-return detectors, so are `calls-loop` and `costly-loop`, so is `divide-before-multiply`.
    **Trail of Bits does not claim high confidence on five of CL10's nine classes.** The project's
    false anchors on those classes are the state of the art, not a defect of this rule set.
  * 26 detectors are HIGH/MEDIUM impact with HIGH confidence and fall **outside CL10** entirely -
    `uninitialized-state`, `write-after-write`, `incorrect-equality`, `locked-ether`,
    `shadowing-state`, `mapping-deletion`, `msg-value-in-nonpayable`, `rtlo`, and so on. Where the
    tool is precise, this taxonomy has no class to put the finding in.

So importing more rules from tools cannot fix "catching wrong": the limit is the taxonomy. What CAN
be imported are the HIGH/HIGH mechanisms that do map onto CL10, and there are four:

  arbitrary-send-erc20   HIGH/HIGH  -> AccessControl   implemented here as ARB_FROM
  incorrect-shift        HIGH/HIGH  -> IntegerOU       implemented here as SHIFT_MIXUP
  tautology              MED/HIGH   -> IntegerOU       implemented here as TAUTOLOGY_UINT
  protected-vars         HIGH/HIGH  -> AccessControl   NOT IMPLEMENTED, see below
  (suicidal              HIGH/HIGH  -> AccessControl   already covered by ACC_SD)

`protected-vars` is deliberately absent. It fires on a variable annotated
`@custom:security write-protection="onlyOwner()"` that is written from a function lacking that
protection - it is driven entirely by a NatSpec annotation. No corpus here carries those
annotations, so the detector would never fire. Shipping it would add a rule that cannot be measured.

VOCABULARY, NOT THRESHOLDS (charter rule 8)
-------------------------------------------
Each mechanism below is Slither's, read from its implementation, and re-expressed as a text
predicate because this project's anchors are text-level. Slither decides on its IR with data
dependency; these approximate that and will be less precise. The probe decides whether each one
earns its place, on corpora Slither's confidence rating cannot vouch for.
"""
import re

# ---------------------------------------------------------------- arbitrary-send-erc20
# Slither: a function calls transferFrom(address,address,uint256) or
# safeTransferFrom(address,address,address,uint256) where the `from` argument is NOT data-dependent
# on msg.sender or address(this). Anyone can then move anyone else's tokens that the contract holds
# an allowance for.
_XFER_FROM = re.compile(r'\.\s*transferFrom\s*\(\s*([^,()]*(?:\([^()]*\))?[^,()]*)\s*,', re.S)
_SAFE_XFER_FROM = re.compile(r'\b(?:safeTransferFrom|SafeERC20\s*\.\s*safeTransferFrom)\s*\('
                             r'\s*[^,()]*\s*,\s*([^,()]*(?:\([^()]*\))?[^,()]*)\s*,', re.S)
# the `from` values that make it safe
_SELF = re.compile(r'\bmsg\s*\.\s*sender\b|\baddress\s*\(\s*this\s*\)|\b_?msgSender\s*\(\s*\)')
_PERMIT = re.compile(r'\.\s*permit\s*\(')


def _arb_from(body):
    for rx in (_XFER_FROM, _SAFE_XFER_FROM):
        for m in rx.finditer(body):
            src = m.group(1) or ''
            if _SELF.search(src):
                continue
            # a literal or an obviously local temp is not the shape Slither flags either
            if re.fullmatch(r'\s*(?:address\s*\(\s*0\s*\)|0x0+|0)\s*', src):
                continue
            # a permit() in the same function means the caller proved consent
            if _PERMIT.search(body):
                continue
            return True
    return False


# ---------------------------------------------------------------- incorrect-shift
# Slither (ShiftParameterMixup): a shift whose VALUE is a constant and whose AMOUNT is not. In Yul
# `shl(bits, value)` takes the bit count first, so an author who writes `shl(value, bits)` thinking
# it is `value << bits` produces exactly that shape. Text form: inside assembly, shl/shr/sar whose
# SECOND argument is a numeric literal.
_ASM = re.compile(r'\bassembly\b\s*(?:"[^"]*"\s*)?\{')
_SHIFT = re.compile(r'\b(?:shl|shr|sar)\s*\(\s*([^,()]+?)\s*,\s*([^,()]+?)\s*\)')
_NUM = re.compile(r'^\s*(?:0x[0-9a-fA-F]+|\d+)\s*$')


def _asm_spans(s):
    out = []
    for m in _ASM.finditer(s):
        i = m.end() - 1
        depth = 0
        j = i
        while j < len(s):
            c = s[j]
            if c == '{':
                depth += 1
            elif c == '}':
                depth -= 1
                if depth == 0:
                    out.append((i, j))
                    break
            j += 1
    return out


def _shift_mixup(body):
    for lo, hi in _asm_spans(body):
        for m in _SHIFT.finditer(body[lo:hi]):
            first, second = m.group(1), m.group(2)
            if _NUM.match(second) and not _NUM.match(first):
                return True
    return False


# ---------------------------------------------------------------- type-based tautology
# Slither: a comparison over an integer type that the type's own range makes always true or always
# false. The two forms that need no type table: an unsigned value compared `< 0` (always false) or
# `>= 0` (always true).
_DECL_UINT = re.compile(r'\buint\d*\s+(?:public\s+|private\s+|internal\s+|memory\s+|calldata\s+|'
                        r'storage\s+|constant\s+|immutable\s+)*([A-Za-z_]\w*)')
_CMP_ZERO = re.compile(r'\b([A-Za-z_]\w*)\s*(<|>=)\s*0\b(?!\s*x)')
_STR = re.compile(r'"[^"\n]*"|\'[^\'\n]*\'')


def _tautology_uint(body):
    t = _STR.sub('""', body)
    unsigned = set(_DECL_UINT.findall(t))
    if not unsigned:
        return False
    for m in _CMP_ZERO.finditer(t):
        if m.group(1) in unsigned:
            return True          # `u < 0` never holds; `u >= 0` always does
    return False


RULES = (('SLI_V15_ARB_FROM', _arb_from, 'WeakAccessMod'),
         ('SLI_V15_SHIFT_MIXUP', _shift_mixup, 'IntegerUO'),
         ('SLI_V15_TAUTOLOGY_UINT', _tautology_uint, 'IntegerUO'))

# Nothing ships until the probe says so. KEEP is filled from measured numbers, not from Slither's
# confidence rating - that rating was earned on Slither's IR with data dependency, not on these text
# approximations, and G9's standing decision forbids shipping on one corpus's evidence.
KEEP = frozenset()


def fires(body):
    out = set()
    for pid, fn, _vt in RULES:
        try:
            if fn(body):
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
    return [(pid, 0) for pid in sorted(kept)]
