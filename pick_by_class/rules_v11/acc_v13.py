r"""acc_v13.py - four AccessControl shapes found unlabelled on real DeFi exploits (ROOTCAUSE_LEDGER G81 (b), G82).

Each is one unprotected privileged action, defined before measuring:
  ACC_V13_UNDERSCORE_PUBLIC   a function named `_x` (the internal-helper convention) that is public/external - or has no
                              visibility at all (pre-0.5 default public, SWC-100) - and writes state or moves funds
                              (Leetswap `_transferFeesSupportingTaxTokens(...) public`)
  ACC_V13_GUARDVAR_SETTER     an unguarded public function that assigns a state variable some sender check in the file
                              compares msg.sender with (NGFS `setProxySync`; G72's shape)
  ACC_V13_PAYOUT_TO_ARG       an unguarded public function that sends the contract's ETH / tokens, or swaps them through a
                              router, to a recipient that is a PARAMETER (not msg.sender), with no debit of a ledger slot
                              (Pledge `swapTokenU(amount, _target)`)
  ACC_V13_CREDIT_FROM_ARG_CALL calls a method on a contract the CALLER supplies as a parameter, then credits msg.sender
                              (Templedao `migrateStake(oldStaking, amount)`: trusts the attacker's contract's answer)
Text level, on comment-blanked source. NEEDS_SOURCE: rules 2 needs the whole file.
"""
import os, re
from acc_v11 import GUARD_MOD, split_decl

NEEDS_SOURCE = True
SENDER = r'(?:msg\s*\.\s*sender|_msgSender\s*\(\s*\))'
GUARD_BODY = re.compile(r'(?:require|assert)\s*\([^;]*' + SENDER + r'\s*(?:==|!=)|(?:require|assert)\s*\([^;]*(?:==|!=)\s*' + SENDER +
                        r'|if\s*\([^;{]*' + SENDER + r'\s*!=|if\s*\([^;{]*!=\s*' + SENDER + r'|hasRole\s*\(|_checkOwner|_checkRole|'
                        r'\bonly\w*\s*\(\s*\)|isOwner\s*\(|ecrecover\s*\(', re.I)
STATE_W = re.compile(r'(?<![\w.])([A-Za-z_]\w*)\s*(?:\[[^\]\n]{0,120}\]\s*|\.\s*\w+\s*)*(?:=(?!=)|\+=|-=|\+\+|--)')
MOVE = re.compile(r'\.\s*(?:transfer|transferFrom|safeTransfer|safeTransferFrom|send|sendValue|call|mint|burn|_mint|_burn|'
                  r'swap\w*)\s*[({]|\b_?(?:transfer|mint|burn)\s*\(')
VIS = re.compile(r'\b(public|external|internal|private)\b')
CTOR = re.compile(r'\bconstructor\b|\binitiali[sz]e\w*\b|\binitializer\b')


from functools import lru_cache


def _params(decl):
    m = re.search(r'\(([^)]*)\)', decl)
    out = {}
    for p in (m.group(1).split(',') if m else []):
        t = re.findall(r'[A-Za-z_]\w*', p)
        if len(t) >= 2: out[t[-1]] = t[0]
    return out


@lru_cache(maxsize=64)
def _contracts(src):
    return set(re.findall(r'\b(?:contract|library)\s+([A-Za-z_]\w*)', src or ''))


@lru_cache(maxsize=64)
def _guard_mods(src):
    mods = set()
    for m in re.finditer(r'\bmodifier\s+(\w+)[^{]*\{', src or ''):
        d, i = 1, m.end()
        while i < len(src) and d:
            d += {'{': 1, '}': -1}.get(src[i], 0); i += 1
        if re.search(SENDER + r'\s*(?:==|!=)|(?:==|!=)\s*' + SENDER + r'|hasRole|_check', src[m.end():i]):
            mods.add(m.group(1))
    return mods


def _guarded(decl, rest, src):
    tail = decl.split(')', 1)[-1] if ')' in decl else ''
    gm = _guard_mods(src)
    return bool(GUARD_MOD.search(tail) or GUARD_BODY.search(rest) or (gm and re.search(r'\b(?:' + '|'.join(map(re.escape, gm)) + r')\b', tail)))


def _reachable(decl):
    v = VIS.search(decl.split(')', 1)[-1] if ')' in decl else decl)
    return v is None or v.group(1) in ('public', 'external')


@lru_cache(maxsize=64)
def _guard_vars(src):
    out = set()
    for m in re.finditer(r'(?:' + SENDER + r'\s*(?:==|!=)\s*(?:address\s*\()?\s*([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*\)?\s*(?:==|!=)\s*' + SENDER + r')', src or ''):
        out.add(m.group(1) or m.group(2))
    return {v for v in out if v not in ('msg', 'tx', 'address', 'this', 'true', 'false', 'owner_')}


@lru_cache(maxsize=64)
def _state_vars(src):
    depth = 0; buf = []
    for ch in src or '':
        if ch == '{': depth += 1; continue
        if ch == '}': depth -= 1; continue
        if depth <= 1: buf.append(ch)
    top = ''.join(buf)
    return set(re.findall(r'(?:^|[;{}])\s*(?:mapping\s*\(.*?\)|[A-Za-z_]\w*(?:\[\d*\])*)\s+(?:(?:public|private|internal|constant|immutable|payable)\s+)*([A-Za-z_]\w*)(?=\s*(?:=|;))', top, re.M))


def fires(body, src=None):
    out = set()
    decl, rest = split_decl(body)
    fn = re.search(r'\bfunction\s+(\w+)', decl)
    if not fn or re.search(r'\b(view|pure|constant)\b', decl) or not _reachable(decl):
        return out
    name = fn.group(1)
    if name in _contracts(src) or CTOR.search(decl):
        return out
    guarded = _guarded(decl, rest, src or '')
    ps = _params(decl)
    writes = {m.group(1) for m in STATE_W.finditer(rest)}
    # 1 underscore name, reachable, effectful
    if name.startswith('_') and not name.startswith('__') and (writes or MOVE.search(rest)) and not guarded:
        out.add('ACC_V13_UNDERSCORE_PUBLIC')
    if guarded:
        return out
    # 2 unguarded setter of a guard variable
    gv = _guard_vars(src or '') & _state_vars(src or '')
    if any(re.search(r'(?<![\w.])' + re.escape(v) + r'\s*=(?!=)', rest) for v in gv):
        out.add('ACC_V13_GUARDVAR_SETTER')
    # 3 contract funds to a parameter recipient, no ledger debit
    addr_ps = {p for p, t in ps.items() if t in ('address', 'payable')}
    own_debit = re.search(r'\b\w+\s*\[[^\]]*\]\s*(?:-=|=\s*0\s*;)', rest)
    if addr_ps and not own_debit:
        for p in addr_ps:
            e = re.escape(p)
            if re.search(r'\b' + e + r'\s*\.\s*(?:transfer|send|sendValue)\s*\(|payable\s*\(\s*' + e + r'\s*\)\s*\.\s*(?:transfer|send|call)|'
                         r'\.\s*(?:safeTransfer|transfer)\s*\(\s*' + e + r'\s*,|\.\s*swap\w*\s*\([^;]*,\s*' + e + r'\s*,', rest):
                out.add('ACC_V13_PAYOUT_TO_ARG'); break
    # 4 call a caller-supplied contract, then credit msg.sender
    for p, t in ps.items():
        m = re.search(r'(?:[A-Z]\w*\s*\(\s*' + re.escape(p) + r'\s*\)|(?<![\w.])' + re.escape(p) + r')\s*\.\s*\w+\s*\(', rest)
        if m and (t == 'address' or t[:1].isupper()) and t not in ('IERC20', 'ERC20', 'IERC721'):
            after = rest[m.end():]
            if re.search(r'\b\w+\s*\[\s*' + SENDER + r'\s*\][^;]*?(?:\+=|=(?!=))|\b_?\w+\s*\(\s*' + SENDER + r'\s*,', after):
                out.add('ACC_V13_CREDIT_FROM_ARG_CALL'); break
    return out


KEEP = frozenset({'ACC_V13_UNDERSCORE_PUBLIC', 'ACC_V13_GUARDVAR_SETTER', 'ACC_V13_PAYOUT_TO_ARG', 'ACC_V13_CREDIT_FROM_ARG_CALL'})


def fires_kept(body, src=None):
    if os.environ.get('RULES_ACC_V13', '0') != '1':
        return set()
    return fires(body, src) & KEEP


def anchors(body, src=None):
    return [(pid, 0) for pid in sorted(fires_kept(body, src))]
