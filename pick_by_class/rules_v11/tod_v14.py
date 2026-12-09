r"""tod_v14.py - the ERC-20 approve race, which is SWC-114's own worked example.

WHY TOD, AND WHY NOT THE OBVIOUS IMPORT (ROOTCAUSE_LEDGER G11)
--------------------------------------------------------------
TOD is the weakest class on BOTH large benchmarks (DAppSCAN 0.308, Salzano 0.357), which by G9's
standard is the best kind of target: two independent corpora pointing at one place.

The obvious move was to import Securify2's formalisation (`eth-sri/securify2`, on disk). Its three
TOD patterns - tod-amount, tod-receiver, tod-transfer - all share one applicability condition:

    externalCall(call), callValue(call, amount), !valueOf([amount, context], "0")

an external call sending non-zero ether. A ceiling check before writing anything (charter rule 7):
of DAppSCAN's 33 TOD no_anchor functions, **0** contain such a call and **23** contain no call at
all. Securify's definition cannot reach a single case here. Ten minutes of counting instead of a
day of implementation - taking a reputable tool's vocabulary still requires checking that the
vocabulary describes the data.

WHAT DAPPSCAN ACTUALLY CALLS TOD
--------------------------------
The 9 dev no_anchor cases, from 9 distinct audit directories, read only after the split was applied
in the harness:

    3  literally `approve()`               <- this module
    1  Synthetix.exchange                  exchange front-running
    1  ImpossibleWrappedToken.deposit      balance-delta accounting
    1  StrategyUtils.getAmountOut          spot quote from a router
    3  setter / initializer / commit-reveal ordering

A third of them are the ERC-20 approve race: `approve()` overwrites an allowance with an absolute
value, so a spender watching the mempool can front-run the change and spend the old allowance and
then the new one. It is the example SWC-114 is written around, and the guards that fix it are
equally standard - require the current allowance to be zero, or compare-and-set.

MEASURED, BOTH BENCHMARKS, ON THE MARGINAL NUMBERS
--------------------------------------------------
  candidate                dappscan dev          dappscan hold         salzano
                           mlift NEW/aud FP/NEW   mlift NEW/aud FP/NEW  mlift NEW  FPlege
  TOD_V14_APPROVE_RACE     12.1   3 / 3    30     10.0   2 / 2    36     0.0   0    134   KEEP
  TOD_V14_SPOT_UNBOUNDED    4.9   1 / 1    74     15.0   2 / 2    24     0.0   0    261   reject
  TOD_V14_APPROVE_STRICT   90.8   1 / 1     4      0.0   0 / 0   inf     0.0   0    124   reject

`mlift` is lift over functions that carry NO anchor of the class yet, and it is the number that
decides. Plain lift ignores that a true positive on an already anchored function is absorbed by
dedupe in production while a false positive is not. That is exactly how INT_V13_RET_ARITH probed at
Salzano lift 5.1 and measured 0.1 once shipped (G12), and it is why the FP-per-gain figures first
written into G11 were wrong: they counted false findings on functions that already carried a TOD
anchor, where no new function is falsely flagged. The real cost of this rule is 30-36 false anchors
per function gained - better than every rule shipped so far, which sit at 48-115.

IT IS NOT A DUPLICATE OF TOD_T1, AND THE PROBE PROVES WHICH PART IS NEW
----------------------------------------------------------------------
The approve race is ALREADY shipped. With RULES_TOD_V2=1 (production), tod_definition.detect
delegates to tod_v2 and emits TOD_T1, which is exactly this mechanism (DAppSCAN 3 TP / 133 FP,
Salzano 1 TP / 1 118 FP, SmartBugs 1 TP / 4 FP). A third route, `_V4_TOD010`, exists and is
default-off with its reason recorded in vulnerability_analyzer.py line 13: "INDEP-DEV CGT P
0.957->0.756 -> TAT, giao chuyen gia TOD" - an earlier session measured a precision drop on an
independent dev set, disabled it, and handed the class to tod_v2. **That prior decision stands and
is not overridden here.**

So what is left for this module? The probe's own two variants answer it. TOD_V14_APPROVE_STRICT
requires the allowance write to be IN the function, like TOD_T1 (`allowed[a][b] = v`); it adds
NEW 1 on dev and **0 on hold**. TOD_V14_APPROVE_RACE also accepts the delegating form, and adds
NEW 3 on dev and 2 on hold. The whole difference between them - and therefore all of the gain - is
the **wrapper**:

    function approve(address spender, uint amount) public returns (bool) {
        _approve(msg.sender, spender, amount);     // the write is in ANOTHER function
        return true;
    }

That is 2 of the 3 dev approve cases (ERC20.approve, TokenInfo.approve; ERC20Facet.approve writes
directly and TOD_T1-style rules can see it). The annotation sits on the public `approve`, the
allowance write sits in the internal `_approve`, so any rule keyed on the write inside the function
body structurally cannot anchor the annotated function. This module adds that one shape and nothing
else - the narrowest statement of its value, and the one the numbers support.

WHY IT SHIPS ON DAPPSCAN EVIDENCE, WHICH G9 FORBIDS IN GENERAL
--------------------------------------------------------------
G9's standing decision is that no candidate ships on DAppSCAN evidence alone. The exception here is
stated on the numbers rather than asserted: **Salzano cannot test this rule.** Its TOD class has 14
positives of which 5 are already anchored, leaving 9 addable; at this rule's marginal recall on
DAppSCAN (~5%) the expected number of Salzano hits is 0.5, so observing 0 is uninformative. That is
a different situation from INT_V13_CHECK_ARITH, where Salzano had 37 addable positives and the
marginal lift was measurable at 1.4 - evidence, and against.

The cost of shipping it anyway is 134 marginal false anchors on Salzano, recorded here so it is not
rediscovered as a surprise. Salzano is 0.4-era token code, so `approve` wrappers delegating to
`_approve` (an OpenZeppelin 4.x idiom) are rare there, which is also why the gain is 0.

`TOD_V14_SPOT_UNBOUNDED` looked good on both DAppSCAN halves (mlift 4.9 / 15.0) and fires on 0 of
Salzano's 14 TOD positives while adding 261 false anchors there - with 261 negatives hit that is not
an underpowered test, so it is rejected. `TOD_V14_APPROVE_STRICT` adds nothing on hold, which is the
measurement that isolates the wrapper as this module's only contribution.
"""
import re

# approve-shaped entry points. increaseAllowance is included because it has the same race when it
# is implemented as an absolute set rather than an increment.
APPROVE_DECL = re.compile(r'\bfunction\s+(?:approve|increaseAllowance|setAllowance)\s*\(')
# an allowance written to an absolute value, or delegated to the internal _approve
ALLOW_W = re.compile(r'\b(?:_?allowances?|_?allowed|allowance)\b[^;\n=]*=(?!=)')
APPROVE_CALL = re.compile(r'\b_approve\s*\(')
# the two standard fixes: require the current allowance to be zero, or compare-and-set against the
# caller's stated expectation
CAS = re.compile(r'require\s*\([^;\n]*\ballowance\w*\b[^;\n]*==\s*0'
                 r'|require\s*\([^;\n]*==\s*_?current\w*'
                 r'|\bcompareAndApprove\b|\bapproveAndCall\b'
                 r'|require\s*\(\s*(?:_?allowances?|_?allowed)\s*\[[^\]]*\]\s*\[[^\]]*\]\s*==')


def _approve_race(body):
    if not APPROVE_DECL.search(body):
        return False
    if CAS.search(body):
        return False
    return bool(ALLOW_W.search(body) or APPROVE_CALL.search(body))


RULES = (('TOD_V14_APPROVE_RACE', _approve_race),)

KEEP = frozenset({'TOD_V14_APPROVE_RACE'})


def fires(body):
    out = set()
    for pid, fn in RULES:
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
    lines = body.split('\n')
    # anchor on the allowance write where there is one, else on the declaration
    for i, ln in enumerate(lines):
        if ALLOW_W.search(ln) or APPROVE_CALL.search(ln):
            return [(pid, i) for pid in sorted(kept)]
    for i, ln in enumerate(lines):
        if APPROVE_DECL.search(ln):
            return [(pid, i) for pid in sorted(kept)]
    return [(pid, 0) for pid in sorted(kept)]
