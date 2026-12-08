"""ree_v12.py - the reentrancy mechanism the v2/v10 rules have no vocabulary for.

How this was found, not guessed. preflight_mech.py put Reentrancy's remaining rule ceiling at 22
no_anchor misses on DAppSCAN. Split by audit directory FIRST (21 dev, 8 hold) and only the dev half
read -- the DoSGas iteration burnt its hold split by reading every case before splitting, and this one
does not repeat that. The 21 dev cases are six distinct causes, not one:

  7  INTERPROCEDURAL. The external call and the state write are in a callee; the annotation sits on the
     caller. MiniDOGE.transfer -> _transfer, BsktEthLPPool.exit -> withdraw/getReward,
     BorrowerOperations._moveTokensAndETHfromAdjustment -> _withdrawLUSD, Compound-style _delegate ->
     _moveDelegates. Every rule in this project is intra-function, so none of them can see this. It is
     the largest group and it needs the call graph solidity_cfg_dfg_builder.py already builds. OPEN.
  7  One audit directory (Gearbox credit adapters): `creditManager.provideCreditAccountAllowance(...)`
     then `creditManager.executeOrder(...)`, with no state write in the adapter at all. Seven cases from
     ONE project is a single observation, not seven; a rule fitted to it would be overfitting by
     construction. NOT PURSUED.
  4  BALANCE DELTA. `balanceOf(address(this))` read, a call that can change state, then the balance read
     again or state written from the difference -- the shape the imBTC/ERC777 and fee-on-transfer attacks
     exploit. Motivated by ImpossibleWrappedToken.deposit, CCapableErc20.gulp, TokensRelayer._relayTokens
     and YearnV2._deposit. Note what the predicate below actually covers: it requires a DOTTED call
     between the two balance reads, so the variant where the intervening call is an internal one
     (`_deposit(dst, wad)`, ImpossibleWrappedToken) is NOT matched by it. That variant is interprocedural
     and belongs to the first group.
  2  TWO TRANSFERS, NO GUARD. Two external value-moving calls in one unguarded function, so a hostile or
     fee-on-transfer token re-enters between them. FixedRateSwap._swap, Exchange.convertFundsFromInput.
  1  A token-receive hook that writes state (SkaleBalances.tokensReceived): the hook *is* the re-entry
     point, since the caller is mid-transfer when it runs.
  2  Guard present and annotated anyway (TokensRelayer, BsktEthLPPool) - the lock veto, already measured
     at +3 of 72 when lifted, which is not worth its FP cost.

Three candidates were written for the three groups a regex can reach and measured with probe_rule.py on
BOTH benchmarks before anything was shipped:

  candidate            dappscan dev        dappscan hold       salzano            verdict
                       rec/lift  NEW/aud   rec/lift  NEW/aud   rec/lift  NEW
  REE_V12_TWO_XFER     .127/10.9  6 / 3    .103/11.8  2 / 2    .034/7.9   1    KEEP
  REE_V12_BAL_DELTA    .127/23.4  8 / 3    .077/36.4  0 / 0    .000/0.0   0    reject
  REE_V12_RECV_HOOK    .013/30.5  1 / 1    .000/ 0.0  0 / 0    .000/0.0   0    reject

BAL_DELTA is the painful one. Its lift is the best of the three and RISES on the hold half (23.4 -> 36.4)
at a false-positive rate of 0.002, so it is nearly free -- but its measured held-out L1 gain is 0 on
DAppSCAN hold and 0 on Salzano, where it fires on no positive at all. Salzano's reentrancy is 0.4-era
(`msg.sender.call.value()()`); the ERC777 / fee-on-transfer shape BAL_DELTA keys on did not exist yet,
which is the same era shift RESULTS_discrimination_v3 measured on the model side. Shipping a rule whose
only evidence is the dev half it was written from is exactly what the project's NO-GO list forbids, so
it is kept here as code and excluded from KEEP. Revisit when a benchmark of 0.8-era code with held-out
reentrancy labels exists.

TWO_XFER is the first rule this session to add held-out cases on BOTH benchmarks: +2 of 39 on DAppSCAN
hold (+0.051 Reentrancy L1) and +1 on Salzano, at lift 7.9-11.8.
"""
import re

from acc_v11 import split_decl

# A reentrancy guard, in any of the forms this corpus actually uses.
GUARD = re.compile(r'\bnonReentrant\b|\bnoReentrancy\b|\block\s*\(\s*\)|\bReentrancyGuard\b|'
                   r'\brequire\s*\(\s*!\s*\w*(?:locked|entered|lock)\b', re.I)

# An external call that MOVES VALUE. `.transfer(` covers both ERC20 transfer and address.transfer;
# `.call{value:` covers the low-level form. A view call cannot re-enter usefully, so none are listed.
XFER = re.compile(r'\.\s*(?:safeTransferFrom|safeTransfer|transferFrom|transfer)\s*\(|'
                  r'\.\s*call\s*\{\s*value\s*:')

# `x = <expr>.balanceOf(...)` - the contract's own holdings read into a local
BAL_READ = re.compile(r'(\w+)\s*=\s*[^;\n]*?\.\s*balanceOf\s*\(\s*(?:address\s*\(\s*this\s*\)|\w+)\s*\)')
# an external call that can change state (so, not a view read)
EXT_MUT = re.compile(r'\.\s*(?:safeTransferFrom|safeTransfer|transferFrom|transfer|send|sendETH|sendValue|'
                     r'deposit|withdraw|mint|burn|swap|exchange|executeOrder|call)\s*(?:\{[^}]*\})?\s*\(')
# a write to something that is not a fresh local declaration
STATE_W = re.compile(r'^\s*(?!(?:u?int\w*|address|bool|bytes\w*|string|mapping)\b)'
                     r'([A-Za-z_]\w*)\s*(?:\[[^\]\n]*\])*\s*(?:=(?!=)|\+=|-=)', re.M)

HOOKS = re.compile(r'\bfunction\s+(?:tokensReceived|onTokenTransfer|onERC721Received|onERC1155Received|'
                   r'tokensToSend|receiveFlashLoan|uniswapV2Call|uniswapV3SwapCallback)\b')


def _two_xfer(decl, rest, body):
    """Two external value-moving calls in one unguarded function."""
    if GUARD.search(body):
        return False
    return len(XFER.findall(rest)) >= 2


def _bal_delta(decl, rest, body):
    """Own-balance read, external state-changing call, then the balance re-read or state written."""
    m = BAL_READ.search(rest)
    if not m:
        return False
    tail = rest[m.end():]
    e = EXT_MUT.search(tail)
    if not e:
        return False
    after = tail[e.end():]
    return bool(re.search(r'\.\s*balanceOf\s*\(', after) or STATE_W.search(after))


def _recv_hook(decl, rest, body):
    if not HOOKS.search(decl):
        return False
    return bool(STATE_W.search(rest) or re.search(r'\b\w+\s*\(', rest))


RULES = (('REE_V12_TWO_XFER', _two_xfer),
         ('REE_V12_BAL_DELTA', _bal_delta),
         ('REE_V12_RECV_HOOK', _recv_hook))

# Only TWO_XFER earned its place: see the table in the module docstring. BAL_DELTA and RECV_HOOK stay as
# code so the next benchmark can retest them without rewriting them, but they do not fire in production.
KEEP = frozenset({'REE_V12_TWO_XFER'})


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
    """(pid, line) for the KEPT rules only. The analyser emits exactly what was measured; ret_v12 and
    tod_v12 both shipped once with anchors() ignoring KEEP, which put rejected pids into production."""
    kept = fires_kept(body)
    if not kept:
        return []
    decl, rest = split_decl(body)
    off = len(decl)
    m = XFER.search(rest)
    ln = body.count('\n', 0, off + (m.start() if m else 0))
    return [(pid, ln) for pid in sorted(kept)]
