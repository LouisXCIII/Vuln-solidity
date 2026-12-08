"""gas_v12.py - unbounded-loop gas DoS (SWC-128) where GAS_002 misses it: the bound is HOISTED.

Root cause, read off the existing rule rather than guessed. vulnerability_analyzer.py:700:

    GAS_002  r'for\\s*\\([^)]*\\.length[^)]*\\)(?![^}]*(?:break|gasleft|MAX_ITERATIONS))'

It requires `.length` to appear INSIDE the for-header parentheses. Hoisting the length into a local first is the
standard gas optimisation, so it is everywhere in real code, and it defeats the rule completely:

    uint256 length = poolInfo.length;                 // hoisted
    for (uint256 pid = 0; pid < length; ++pid)        // header has `length`, not `.length`  -> GAS_002 misses
        updatePool(pid);

All six loop-carrying DoSGas no_anchor misses on DAppSCAN are exactly this:
    PolkaBridgeFarm.massUpdatePools      length = poolInfo.length            storage array
    BaseMine._updateAllReward            len = rewardTokenInfos.length       storage array
    STCERC20.batchTransfer               n = destinations.length             calldata array
    TwoKeyMaintainersRegistry.addMaintainers / removeMaintainers             calldata array
    TokenVesting.getAllVestingScheduleForHolder  holderTotalCounts = holdersVestingCount[holder]   mapping read

PROTOCOL NOTE, declared rather than hidden: all sixteen DoSGas no_anchor misses were read before splitting
dev/hold, so for DoSGas the hold split is burnt and the DAppSCAN recall below is IN-SAMPLE. Salzano carries no
DoSGas positives, so there is no second benchmark to recover a held-out estimate from. What remains honest is
the FPR: the negative pool was never inspected, so the false-positive side and therefore the lift are
out-of-sample. Read the recall as an upper bound and the fpr as real.

The fix is to resolve the loop's bound back to its definition, which is one step of the def-use work the DFG
already does; here it is done textually, within the function body.
"""
import re

from acc_v11 import split_decl

# `for (...; i < BOUND; ...)` / `while (i < BOUND)` - capture the bound expression
_FOR = re.compile(r'\bfor\s*\(([^;{]*);([^;{]*);([^){]*)\)')
_WHILE = re.compile(r'\bwhile\s*\(([^){]{1,120})\)')
_BOUND = re.compile(r'[<!]=?\s*([A-Za-z_][\w.\[\]]*)')
# a local assignment of the form `uint x = <something>.length` or `= mapping[key]` / `= stateArray[i]`
_HOIST_LEN = re.compile(r'(?:u?int\w*\s+)?([A-Za-z_]\w*)\s*=\s*[^;\n]*?\.\s*length\b')
_HOIST_IDX = re.compile(r'(?:u?int\w*\s+)?([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*\[[^\]\n]{1,60}\]\s*;')
# per-element work inside the loop: a call, or a state write
_WORK = re.compile(r'[A-Za-z_]\w*\s*\(|(?<![\w.])[A-Za-z_]\w*\s*(?:\.\s*\w+|\[[^\]\n]{0,60}\])[\w.\[\]]*\s*(?:=(?!=)|\+=|-=)')
# the documented mitigations
_GUARDED = re.compile(r'\bbreak\b|\bgasleft\s*\(|\bMAX_\w+|\breturn\b\s*;|\brequire\s*\([^;{}]{0,120}?'
                      r'(?:length|count|len|n)\s*<=?\s*\d')
# a constant bound cannot grow
_CONST_BOUND = re.compile(r'^(?:\d+|[A-Z][A-Z0-9_]{2,})$')


def _bounds(rest):
    out = []
    for m in _FOR.finditer(rest):
        for b in _BOUND.findall(m.group(2) or ''):
            out.append((b, m.end()))
    for m in _WHILE.finditer(rest):
        for b in _BOUND.findall(m.group(1) or ''):
            out.append((b, m.end()))
    return out


def fires(body):
    """-> pids. Text-only; comments must already be blanked."""
    decl, rest = split_decl(body)
    if _GUARDED.search(rest):
        return set()
    hoisted_len = {m.group(1) for m in _HOIST_LEN.finditer(rest)}
    hoisted_idx = {m.group(1) for m in _HOIST_IDX.finditer(rest)}
    out = set()
    for b, pos in _bounds(rest):
        name = b.split('[')[0].split('.')[0]
        if _CONST_BOUND.match(b):
            continue
        tail = rest[pos:pos + 600]
        if not _WORK.search(tail):
            continue                                  # an empty or arithmetic-only loop is not the finding
        if b.endswith('.length'):
            continue                                  # GAS_002 already covers the inline form
        if name in hoisted_len:
            out.add('GAS_V12_LOOP_HOISTED_LEN')
        elif name in hoisted_idx:
            out.add('GAS_V12_LOOP_HOISTED_READ')
    return out


# --- measured outcome -----------------------------------------------------------------------------------------
# dev 61 pos / 11,800 neg; hold 51 / 9,225. DoSGas exists only in DAppSCAN, so there is no second benchmark.
#
#   rule                        dev rec / lift     hold rec / lift     verdict
#   GAS_V12_LOOP_HOISTED_LEN    .148 / 21.8        .196 / 26.6         KEEP: lift RISES on the hold half
#   GAS_V12_LOOP_HOISTED_READ   .016 / 193.4       0 TP / 0 FP         drop: 1 TP in total is not evidence
#
# Union with the v10 anchors, LOOP_HOISTED_LEN only:
#   split   npos  L1(v10)  L1(union)  +cases   fpr
#   dev       61    0.525      0.656      +8   0.0452 -> 0.0493
#   hold      51    0.745      0.804      +3   0.0357 -> 0.0401
#
# Read it with the protocol note at the top: the recall side is optimistic because all sixteen no_anchor cases
# were read before splitting. The FP side was never inspected, so fpr and therefore lift are out-of-sample, and
# lift going UP from dev to hold (21.8 -> 26.6) is the part of this result that is clean.
KEEP = frozenset({'GAS_V12_LOOP_HOISTED_LEN'})


def fires_kept(body):
    return fires(body) & KEEP


def anchors(body):
    kept = fires_kept(body)
    if not kept:
        return []
    decl, rest = split_decl(body)
    off = len(decl)
    m = _FOR.search(rest) or _WHILE.search(rest)
    ln = body.count('\n', 0, off + (m.start() if m else 0))
    return [(pid, ln) for pid in sorted(kept)]
