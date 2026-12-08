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

from acc_v11 import split_decl, is_guarded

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


RULES = (('ACC_V12_RECV_WRITES', _recv_writes),
         ('ACC_V12_OPEN_INIT', _open_init))

KEEP = frozenset({'ACC_V12_RECV_WRITES'})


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
    m = ANY_W.search(rest)
    ln = body.count('\n', 0, len(decl) + (m.start() if m else 0))
    return [(pid, ln) for pid in sorted(kept)]
