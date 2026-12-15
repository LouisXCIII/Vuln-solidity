r"""label_emit.py - emit weak labels with a per-class policy instead of one global OR.

WHAT THIS REPLACES
------------------
`label_unified_v9` emits a label when ANY rule of a class fires (OR). Measured on real audited DApp
code that gives precision 0.003-0.087 (RESULTS_label_model_2026-12-08), i.e. the labels fed to
training are mostly wrong. Precision, not reach, is the binding quantity for the product.

WHAT THE MEASUREMENTS ALLOW, AND WHAT THEY DO NOT (ROOTCAUSE_LEDGER G15, G16)
-----------------------------------------------------------------------------
Four policies were compared per class (label_policy.py), with the mechanism FAMILY - not the raw
pattern id - as the unit of agreement, because 22 of the rules are `REEN_V10_*` variants of one
mechanism and counting pids lets one mechanism agree with itself.

Result 1. A policy selected on DAppSCAN dev and applied everywhere is WORSE on the other corpora:
UnusedReturn F1 0.509 -> 0.002 on Salzano and 0.876 -> 0.000 on SmartBugs, because `BEST` pins a
rule identity (`RET_001`, which barely fires on 0.4-era code where `EXC_007` dominates at lift 392).
A labelling policy fitted on one corpus transfers no better than a classifier does (G9).

Result 2. Even choosing per class with the check sets included - an illegitimate selection, used
only to find the ceiling - a FIXED per-class policy beats OR on just **3 of 9 classes**:

    AccessControl  FAMILY-2  worst-case F1 0.121 vs OR 0.053   x2.28
    IntegerOU      BEST      worst-case F1 0.247 vs OR 0.131   x1.88   <- rule identity, not portable
    Timestamp      FAMILY-2  worst-case F1 0.110 vs OR 0.089   x1.24
    the other six  OR already best

So this module ships the two wins that rest on a **corpus-invariant** policy and leaves the rest on
OR. It is a real improvement and a small one; the ceiling of the fixed-policy idea is now measured,
which is why the next step is a per-function model rather than more policy search (see
ARCHITECTURE_signature_model.md).

SELECTION LEGITIMACY
--------------------
The policy is chosen on DAppSCAN (dev and hold), which is a corpus this project may fit on - it is
not on the never-train list (HANDOFF.md:85). Salzano and SmartBugs-curated are used ONLY to confirm
the choice does not reverse there; they never enter the selection. Numbers for them are reported by
label_policy.py and reproduced in G16.

FAMILY-2 means two distinct mechanism families fire, which contains no rule identity and no corpus,
so it carries nothing from DAppSCAN into a new contract. That is the property that makes it
shippable, and it is why FAMILY-2 is preferred over BEST even where BEST scores higher.
"""
import os
import re
import json
import argparse
import collections

import sys

# python3 -I drops the script's own directory from sys.path, as every other module here works around
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(1, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))   # repo root: label_unified_v9
from label_policy import family, WITHDRAWN            # one definition of a mechanism family
# G85: the data-flow AccessControl family (G83 intra-procedural, G84 across functions and contracts) is ANCHORS ONLY -
# candidates for the model (tier C). G84 measured no out-of-sample label gain, so these pids never vote: without this a
# DF_* anchor beside ACC_OWN made a second family and lifted a tier-B label to tier A.
ANCHOR_ONLY = {'DF_UNAUTH_MINT', 'DF_GUARDVAR_WRITE', 'DF_UNVALIDATED_CALLBACK', 'DF_UNAUTH_PAYOUT', 'DF_THIRDPARTY_SPEND',
               'DF_UNTRUSTED_CREDIT', 'DF_UNGUARDED_SETTER', 'DF_ACT_FOR_PARAM', 'DF_ARBITRARY_CALL', 'DF_REENTRANT_HOOK', 'DF_SANDWICHABLE_SWAP', 'DF_REENTRANT_TOKEN', 'DF_STALE_EXPOSED', 'DF_READONLY_PRICE', 'DF_ERC777_SENDER', 'DF_FLASH_UNLOCKED'}
# G87: DF_ARBITRARY_CALL labels CallToUnknown (policy need 1): cve CTU +1 TP 0 FP (ATN's custom_fallback defect),
# SmartBugs 0, DAppSCAN +1 (PoolTogether LootBox executeCalls), Salzano +6 on a class it has no gold for.
# DF_UNAUTH_MINT as a solo label was measured and NOT taken: DeFi v2 AccessControl labels 1 -> 4 of 13, but F1 falls on
# cve .757 -> .726, Salzano .281 -> .272, DAppSCAN .108 -> .101 (ext_tools/df_label_policy.py) - the user's trade-off.

# Per class: how many distinct mechanism families must fire for a label to be emitted.
# 1 == OR, the current behaviour. Only the two corpus-invariant wins are raised.
POLICY = {
    # The one class where requiring two independent mechanisms wins on net, measured on all three:
    #   DAppSCAN  F1 0.057 -> 0.047 (-0.010)  but precision 0.030 -> 0.080, 2.7x
    #   Salzano   F1 0.060 -> 0.291 (+0.231)      precision 0.031 -> 0.344, 11x
    #   SmartBugs F1 0.255 -> 0.316 (+0.061)      precision 0.150 -> 0.353, 2.4x
    'AccessControl': 2,
    # Timestamp was raised to 2 and then REVERTED, on its own numbers. max-min F1 chose it
    # (DAppSCAN hold 0.089 -> 0.110) but max-min ignores losses above the minimum, and the losses
    # are large: Salzano 0.564 -> 0.156 and SmartBugs 0.326 -> 0.214. Trading +0.016 on DAppSCAN for
    # -0.52 across the other two is a bad trade on any accounting. The selection criterion was wrong,
    # not the measurement.
    'Timestamp':     1,
    'IntegerOU':     1,     # BEST scored higher but pins a rule identity; not portable
    'Reentrancy':    1,
    'UnusedReturn':  1,
    'DoSGas':        1,
    'DoS':           1,
    'TOD':           1,
    'CallToUnknown': 1,     # 11 positives on one corpus; G10b says report separately or not at all
}
DEFAULT_MIN_FAMILIES = 1

# G69/G70. Mechanism for rules whose VOTE depends on context from the source (anchors are never affected).
# Tried for ACC_V11_PRIV_FUNDS and REVERTED - both variants failed to replicate (G70):
#   no vote at all           cve P .752 -> .989 (R .647 kept) but Salzano R .250 -> .045, SmartBugs R .286 -> .190
#   vote only if unguarded   cve unchanged (its 28 FPs are unguarded public payout flows: buy(), giveBirth(),
#                            token-sale fallbacks), Salzano R .250 -> .091 (14 of its lost golds carry a
#                            require(msg.sender == ...) check)
# AccessControl therefore stays on FAMILY-2 with every rule voting, as before.
CONTEXT_VOTE = {}
NO_VOTE = {}

# G78. Rules that each describe ONE exploitable mechanism by themselves - declared from their definitions, before
# measuring: a reversed signature/balance check, spending a third party's funds without an allowance, crediting the
# caller for nothing, a misnamed (0.4) constructor, tx.origin authorization, and an unchecked ecrecover() == 0 where
# the recovered address is a caller-supplied one whose ledger is then changed (ctx_provenance.ecrecover_zero_
# exploitable; on cve it kept 20 of 28 firings with all 20 golds, and it dropped 6 of 8 Salzano and 5 of 6 DAppSCAN
# firings with no gold lost anywhere). Alone they do not meet FAMILY-2; they add a tier-'B' label instead of
# replacing the policy, because SmartBugs moved by one FP (tx.origin) - see ROOTCAUSE_LEDGER G78.
MECHANISM_SOLO = {'AccessControl': {'ACC_V12_VERIFY_REVERSED', 'ACC_V12_SPEND_NO_ALLOW', 'ACC_V12_FREE_CREDIT',
                                    'ACC_V12_NAMED_CONSTRUCTOR', 'ACC_V11_TXORIGIN', 'ACC_V12_ECRECOVER_ZERO'}}
# G81. Added by definition (acc_v2.DESC: each names one unprotected privileged action): unprotected owner/role write,
# unprotected mint, unprotected selfdestruct / delegatecall / upgrade, a no-op or inverted modifier, an initializer of a
# never-initialized library, and an unvalidated cross-contract callback (flash-loan / receive hooks). Prompted by the
# DeFi mechanism benchmark (dfhl_mech_v1: ROI transferOwnership, Shezmu mint, Moonhacker executeOperation fired one of
# these alone and got no label); checked out of sample on cve and SmartBugs (ROOTCAUSE_LEDGER G81).
MECHANISM_SOLO_V2 = {'ACC_OWN', 'ACC_MINT', 'ACC_SD', 'ACC_DLG', 'ACC_UPG', 'ACC_MODNOP', 'ACC_MODINV', 'ACC_INITLIB',
                     'ACC_V10_CALLBACK'}
if os.environ.get('LABEL_ACC_SOLO_V2', '1') == '1':
    MECHANISM_SOLO['AccessControl'] = MECHANISM_SOLO['AccessControl'] | MECHANISM_SOLO_V2

# G67. Classes whose label also needs CONTEXT from the source, beyond which rules fired. Reentrancy, by the
# project's definition ("a .call carrying value, followed by a state write"), is labelled only when a
# value-carrying low-level call goes to a USER-chosen callee and state is written after it. Measured on the
# firings: Salzano P .038 -> .649 (R .82 -> .42), SmartBugs .207 -> .800 (R .97 -> .90). Without the source the
# context cannot be checked and no Reentrancy label is emitted.
NEEDS_CONTEXT = {'Reentrancy', 'IntegerOU', 'UnusedReturn'}
# G79. UnusedReturn tier A: a low-level .call / .send / .delegatecall whose result is DISCARDED (a statement of
# its own - not inside require/if/return, not assigned). A failed low-level call does not revert, so the contract
# carries on as if it paid. ERC20 transfers with an ignored bool stay tier B (G57/G58: mechanism-true, but whether
# the token can return false is not in the text).
# G75. The context gates GRADE a label, they no longer remove it. Measured on the T1-EXPLOIT tier (DeFiHackLabs
# < 2025): on the 15 entry functions of the 7 real reentrancy exploits the Reentrancy gate kept 0 (modern DeFi
# reentrancy is read-only, cross-function or token-hook, not `.call.value` then a write), and the IntegerOU gate
# kept 13 of 28 exploited functions where an IntegerOU rule fired. A filter that drops real exploits cannot decide
# whether a label exists. So: tier 'A' = the context holds (the precise subset, SmartBugs Reentrancy .80, cve
# IntegerOU .57), tier 'B' = the policy is met but the context does not hold or cannot be checked.
TIERED = True
# G71. IntegerOU: the raw operation must have a caller-controlled, unbounded, unprotected operand in a reachable
# non-constructor function (ctx_integer.py). label_emit legacy -> new in ROOTCAUSE_LEDGER G71.


_LOWSTMT = re.compile(r'(?:^|[;{}]\s*)(?!require|assert|if|return)[^;{}=]*?\.\s*(?:call|send|delegatecall)\s*'
                      r'(?:\{[^}]*\}|\.\s*value\s*\([^)]*\)|\.\s*gas\s*\([^)]*\))*\s*\(', re.M)


def context_ok(cls, func_text, file_ctx):
    """G67 context gate for a class in NEEDS_CONTEXT. False when the source is not available."""
    if func_text is None or file_ctx is None:
        return False
    if cls == 'Reentrancy':
        from ctx_provenance import lowval_user, _CTX
        _CTX[0] = file_ctx
        return lowval_user(func_text, file_ctx, need_write=True)
    if cls == 'UnusedReturn':
        from acc_v11 import split_decl
        return bool(_LOWSTMT.search(split_decl(func_text)[1]))
    if cls == 'IntegerOU':
        from ctx_integer import exploitable_ops_v4          # G77
        return exploitable_ops_v4(func_text, file_ctx) > 0
    return True


def unguarded(func_text, file_ctx):
    """G69: the function has no access check (modifier, require(msg.sender == ...), hasRole, named 0.4
    constructor). False when the source is not available."""
    if func_text is None or file_ctx is None:
        return False
    from ctx_provenance import access_checked
    return not access_checked(func_text, file_ctx)


_BV = r'(?:\bnow\b|block\s*\.\s*(?:timestamp|number|difficulty|coinbase|gaslimit|prevrandao)|\bblockhash\s*\()'
_RANDOM = re.compile(r'(?:keccak256|sha3|sha256|ripemd160)\s*\([^;]*' + _BV + r'|' + _BV + r'[^;]*%|%[^;]*' + _BV +
                     r'|\bblockhash\s*\(|block\s*\.\s*(?:difficulty|coinbase|prevrandao)')


def timestamp_mechanism(func_text):
    """G73/G75: the Timestamp class merges two mechanisms (CL10 maps SWC-116 and SWC-120 to one head).
    'BadRandomness' - a block value feeds a hash, a modulo or blockhash (SWC-120, attacker-steerable);
    'TimeDependence' - any other use (comparisons, deadlines, arithmetic; SWC-116)."""
    return 'BadRandomness' if _RANDOM.search(func_text) else 'TimeDependence'


def label_one(fired, func_text=None, file_ctx=None):
    """fired: iterable of 'Class/PATTERN_ID' strings for one function. func_text / file_ctx (a
    ctx_provenance.FileCtx of the comment-blanked file) are needed for the classes in NEEDS_CONTEXT.

    Returns {class: {'families': [...], 'pids': [...], 'n_families': k}} for the classes whose
    policy is satisfied. Withdrawn rules and NO_VOTE rules never count as a vote."""
    byc = collections.defaultdict(lambda: (set(), set()))
    for s in fired:
        cls, _, pid = s.partition('/')
        base = pid.split('@')[0]
        if not cls or pid in WITHDRAWN or base in NO_VOTE.get(cls, ()) or base in ANCHOR_ONLY:
            continue
        if base in CONTEXT_VOTE.get(cls, ()) and not unguarded(func_text, file_ctx):
            continue
        fams, pids = byc[cls]
        fams.add(family(pid))
        pids.add(pid)
    out = {}
    for cls, (fams, pids) in byc.items():
        need = POLICY.get(cls, DEFAULT_MIN_FAMILIES)
        if len(fams) < need and TIERED:
            solo = {p.split('@')[0] for p in pids} & MECHANISM_SOLO.get(cls, set())
            if 'ACC_V12_ECRECOVER_ZERO' in solo:
                from ctx_provenance import ecrecover_zero_exploitable
                if func_text is None or not ecrecover_zero_exploitable(func_text):
                    solo.discard('ACC_V12_ECRECOVER_ZERO')
            if solo:
                out[cls] = dict(families=sorted(fams), pids=sorted(pids), n_families=len(fams), tier='B',
                                mechanism_solo=sorted(solo))
            continue
        if len(fams) >= need:
            tier = 'A'
            if cls in NEEDS_CONTEXT and not context_ok(cls, func_text, file_ctx):
                if not TIERED:
                    continue
                tier = 'B'
            # G88 had DF_REENTRANT_HOOK lift Reentrancy to tier A and G87 had DF_ARBITRARY_CALL label CallToUnknown; both were
            # put back to ANCHOR_ONLY on 2026-12-15 (user / Codex): candidates emit no label before the local agent-gold gate
            # (CLOUD_CANDIDATES_T1_FOR_LOCAL_2026-12-15.md).
            out[cls] = dict(families=sorted(fams), pids=sorted(pids), n_families=len(fams), tier=tier)
            if cls == 'Timestamp' and func_text is not None:
                out[cls]['mechanism'] = timestamp_mechanism(func_text)
    return out


def mech_gold(path):
    """SmartBugs-curated keeps the two mechanisms in separate category directories; elsewhere unknown (None)."""
    if '/bad_randomness/' in '/' + path: return 'BadRandomness'
    if '/time_manipulation/' in '/' + path: return 'TimeDependence'
    return None


def main():
    ap = argparse.ArgumentParser(description='apply the per-class labelling policy to an LF matrix')
    ap.add_argument('--lf', required=True, help='ext_lf_spec.jsonl.gz from ext_measure')
    ap.add_argument('--out', default=None, help='write labelled rows as JSONL here')
    ap.add_argument('--report', action='store_true', help='score against the gold column')
    ap.add_argument('--src-root', default=None,
                    help='directory the rows\' paths are relative to; needed for the context classes '
                         '(NEEDS_CONTEXT) - without it they emit no label')
    ap.add_argument('--legacy', action='store_true', help='G67/G69 off: old behaviour, for A/B')
    a = ap.parse_args()

    import gzip
    if a.legacy:
        NO_VOTE.clear(); NEEDS_CONTEXT.clear(); CONTEXT_VOTE.clear(); MECHANISM_SOLO.clear()
    rows = [json.loads(l) for l in gzip.open(a.lf, 'rt')]
    st = collections.defaultdict(collections.Counter)
    fo = open(a.out, 'w') if a.out else None
    files = {}
    if a.src_root:
        from label_unified_v9 import blank_comments_keep_bytes as _blank
        from ctx_provenance import FileCtx
    for o in rows:
        if o.get('excluded'):
            continue
        ft = fc = None
        if a.src_root and any(f.partition('/')[0] in NEEDS_CONTEXT | {'Timestamp', 'AccessControl'} or f.partition('/')[2].split('@')[0] in CONTEXT_VOTE.get(f.partition('/')[0], ()) for f in o['fired']):
            p = o['path']
            if p not in files:
                try:
                    txt = _blank(open(os.path.join(a.src_root, p), encoding='utf-8', errors='replace').read())
                    files[p] = (txt.split('\n'), FileCtx(txt))
                except OSError:
                    files[p] = None
            if files[p]:
                L, fc = files[p]
                s0, t0 = o['span']
                ft = '\n'.join(L[s0 - 1:t0])
        lab = label_one(o['fired'], ft, fc)
        if fo:
            fo.write(json.dumps(dict(path=o['path'], span=o['span'], fn=o.get('fn'),
                                     labels=sorted(lab), detail=lab)) + '\n')
        gold = set(o.get('gold') or [])
        for cls in set(lab) | gold:
            k = ('tp' if cls in lab and cls in gold else
                 'fp' if cls in lab else 'fn')
            st[cls][k] += 1
            if cls in NEEDS_CONTEXT or cls in MECHANISM_SOLO:   # the tier-A subset, scored on its own
                inA = cls in lab and lab[cls].get('tier') == 'A'
                st[cls + '[A]']['tp' if inA and cls in gold else 'fp' if inA else 'fn' if cls in gold else 'tn'] += 1
        mg = mech_gold(o['path']) if 'Timestamp' in gold else None
        if o['path'].startswith('dataset/') and ('Timestamp' in lab or mg):    # mechanism gold exists (SmartBugs layout)
            m = lab.get('Timestamp', {}).get('mechanism')
            for mech in ('BadRandomness', 'TimeDependence'):
                k = ('tp' if m == mech and mg == mech else 'fp' if m == mech else 'fn' if mg == mech else None)
                if k and (mg is not None or m == mech):
                    st['Timestamp:' + mech][k] += 1
    if fo:
        fo.close()
        print('wrote %s (%d functions)' % (a.out, len(rows)))
    if a.report:
        print('%-14s %5s %6s %6s %6s %7s %7s %7s' %
              ('class', 'need', 'TP', 'FP', 'FN', 'prec', 'rec', 'F1'))
        for cls in sorted(st):
            c = st[cls]
            p = c['tp'] / (c['tp'] + c['fp']) if c['tp'] + c['fp'] else 0.0
            r = c['tp'] / (c['tp'] + c['fn']) if c['tp'] + c['fn'] else 0.0
            f = 2 * p * r / (p + r) if p + r else 0.0
            print('%-14s %5d %6d %6d %6d %7.3f %7.3f %7.3f'
                  % (cls, POLICY.get(cls, DEFAULT_MIN_FAMILIES), c['tp'], c['fp'], c['fn'], p, r, f))


if __name__ == '__main__':
    main()
