"""tod_v11.py - candidate TOD (SWC-114) rules, derived from the DAppSCAN *dev* split only.

Protocol. The 89 DAppSCAN TOD positives were split by AUDIT directory with
md5('tod|'+audit) % 5 < 3 -> dev (41 positives, 31 audits), else hold (48 positives, 31 audits). Only the dev half
was read while writing these rules; the hold half and Salzano's 14 TOD positives were never inspected.
Split by audit, not by file, because files inside one audited DApp are near-duplicates (HANDOFF.md section 2).

What the dev split showed. Of the 25 dev misses, 12 had no finding of any class inside the span. Those 12 fall into
four shapes, and the single largest is the one the v10 rule set does not look for at all:

  1. the ERC-20 approve race - the textbook SWC-114. 3 of the 12 no-finding misses are literally
     `function approve(address spender, uint amount) public returns (bool) { _approve(msg.sender, spender, amount); }`
     and 2 more of the wrong-class misses write an approval mapping directly
     (`_allowedWithdrawals[msg.sender][spender] = amount`, `allowedValidators[signer][validator] = approval`).
     v10 has no rule for it: every TOD_* pid is about DeFi price/deadline shape.
  2. a slippage bound computed from the same block's price: getAmountsOut(...) -> amountOut -> used as the
     minimum-out argument of the swap that follows. A guard derived from the quote it is guarding is not a guard.
  3. a swap with a literal 0 minimum out.
  4. first-caller-wins initialisation: `function initialize(...) external { require(slot0.sqrtPriceX96 == 0); ... }`.

Each rule is narrow on purpose: the measured problem in the weak classes is precision.
"""
import re

from acc_v11 import split_decl, VIS_OPEN

# --- 1. approve race ----------------------------------------------------------------------------------------
# A direct write of a two-level approval mapping: allowance[owner][spender] = amount. Any of the spellings in the
# corpus (_allowances, allowed, _allowedWithdrawals, allowedValidators, approvals).
ALLOW_WRITE = re.compile(r'\b_?(?:allowance\w*|allowed\w*|approval\w*|approve[dD]\w*)\s*'
                         r'\[[^\]\n]{1,80}\]\s*\[[^\]\n]{1,80}\]\s*=\s*[^=]')
# The OpenZeppelin spelling: _approve(msg.sender, spender, amount) inside a public approve().
APPROVE_CALL = re.compile(r'\b_approve\s*\(\s*(?:msg\s*\.\s*sender|_msgSender\s*\(\s*\))\s*,')
# The documented mitigation: refuse to overwrite a non-zero allowance, or require the caller to pass the old value.
ZERO_GUARD = re.compile(r'(?:require|revert|if)\s*\([^;{]{0,200}?'
                        r'(?:==\s*0\b|0\s*==|!=\s*0\b|0\s*!=|_?currentAllowance|oldValue|expected\w*)')
# increaseAllowance / decreaseAllowance are the mitigation, not the bug.
SAFE_NAME = re.compile(r'\bfunction\s+(?:increase|decrease)Allowance\b')


def fires(body):
    """-> set of pids this function body matches. Text-only, runs on CLEANED source."""
    out = set()
    decl, rest = split_decl(body)
    if not VIS_OPEN.search(decl) or SAFE_NAME.search(decl):
        return out
    if (ALLOW_WRITE.search(rest) or APPROVE_CALL.search(rest)) and not ZERO_GUARD.search(rest):
        out.add('TOD_V11_APPROVE')
    return out


# --- 2/3. slippage bound derived from the quote it guards, and a zero minimum ------------------------------
QUOTE = re.compile(r'\b(?:[A-Za-z_]\w*\s*)?=\s*[^;]{0,200}?\bget(?:Amounts?(?:Out|In)|Reserves|Price\w*|Quote\w*)\s*\(')
QUOTE_VAR = re.compile(r'(?:uint\d*\s*(?:\[\s*\]\s*)?(?:memory\s+)?)?\b([A-Za-z_]\w*)\s*=\s*'
                       r'[^;]{0,200}?\bget(?:Amounts?(?:Out|In)|Reserves|Quote\w*)\s*\(')
SWAP_CALL = re.compile(r'\.\s*(swap[A-Za-z]*|exactInput\w*|exactOutput\w*)\s*\(')
ZERO_MIN = re.compile(r'\.\s*swap[A-Za-z]*\s*\(\s*[^;]{0,200}?(?<![\w.])0\s*,')


def _call_text(rest, m, span=500):
    return rest[m.end():m.end() + span]


def fires_slip(body):
    out = set()
    decl, rest = split_decl(body)
    sw = list(SWAP_CALL.finditer(rest))
    if sw:
        qvars = {m.group(1) for m in QUOTE_VAR.finditer(rest) if m.group(1)}
        for m in sw:
            seg = _call_text(rest, m)
            # the quote must be computed BEFORE this swap, and its variable used inside the swap's arguments
            if qvars and any(re.search(r'(?<![\w.])' + re.escape(v) + r'\b', seg) for v in qvars) \
               and QUOTE.search(rest[:m.start()]):
                out.add('TOD_V11_SLIP_SELF')
                break
        if ZERO_MIN.search(rest):
            out.add('TOD_V11_SWAP_ZEROMIN')
    return out


# --- 4. first-caller-wins initialisation -------------------------------------------------------------------
INIT_NAME = re.compile(r'\bfunction\s+(?:initialize|initialise|init|setup|createPool|createPair)\b')
INIT_ONCE = re.compile(r'(?:require|revert|if)\s*\([^;{]{0,200}?'
                       r'(?:==\s*0\b|0\s*==|==\s*address\s*\(\s*0\s*\)|!\s*initiali[sz]ed|initiali[sz]ed\s*==\s*false)')
HAS_GUARD = re.compile(r'\b(only[A-Z]\w*|auth[A-Za-z]\w*|initializer|reinitializer)\b')


def fires_init(body):
    out = set()
    decl, rest = split_decl(body)
    if not VIS_OPEN.search(decl) or HAS_GUARD.search(decl):
        return out
    if INIT_NAME.search(decl) and INIT_ONCE.search(rest):
        out.add('TOD_V11_FIRST_INIT')
    return out


def fires_all(body):
    return fires(body) | fires_slip(body) | fires_init(body)


# --- measured outcome: NEGATIVE. Do not integrate. -----------------------------------------------------------
# dev 41 pos / 12,414 neg; hold 48 / 8,634; salzano 14 / 42,618. recall, lift:
#
#   rule                   dev            hold           salzano        verdict
#   TOD_V11_APPROVE        .220  24.1     .042   5.7     .071   2.2     DROP: 1,407 FP on salzano, lift 2.2
#   TOD_V11_SWAP_ZEROMIN   .146  45.4     .104  50.0     - (0 rows)     lift holds, but adds 0 cases (see below)
#   TOD_V11_SLIP_SELF      .073 908.3     .000 (0/2 FP)  - (0 rows)     narrow, adds 0 cases
#   TOD_V11_FIRST_INIT     .073  50.5     .000 (0/5 FP)  .000 (0/4)     DROP: does not generalise
#
# Union with the v10 anchors, keeping only the two rules whose lift survived the hold split:
#
#   split          npos  L1(v10)  L1(v11only)  L1(union)  +cases
#   dev              41    0.390        0.195      0.390       0
#   hold             48    0.250        0.104      0.250       0
#   salzano_hold     14    0.357        0.000      0.357       0
#
# Every TP of SWAP_ZEROMIN and SLIP_SELF already carries a v10 TOD anchor, so neither moves L1. The one rule that
# did add recall - the ERC-20 approve race, which IS the textbook SWC-114 - fires on essentially every ERC-20 in the
# corpus, so as an ANCHOR it is noise (lift 2.2). It would only be usable as a feature inside a label model, where
# its prior can be weighed, not as a region marker.
#
# What the dev inspection says is actually needed, and why text rules cannot do it: the remaining TOD misses are
# admin setters that change a parameter pending user transactions depend on, proposal-queue position races, and
# price-dependent exchange paths. Those are properties of ORDER and of what state a pending transaction reads -
# semantic, not textual. TOD needs the DFG the pipeline already builds, not more regexes.
KEEP = frozenset()           # nothing here earns a place in the anchor set


def fires_kept(body):
    return fires_all(body) & KEEP
