"""hosts_v5.py (2026-12-16) - host preconditions for mutation v5 (guard removal on real deployed / audited code). Static text only.

classify(code) -> sorted list of ops whose precondition holds for one function (public / external, non-view):
  CTU_NAT  CTU v12 already fires (natural strict-CTU candidate; rule dev precision 0.44 -> needs rating, not a mutation host)
  CT_G1    an access gate (only* modifier, msg.sender require / if-revert, _check*(), hasRole) exists and removing it makes CTU v12 fire
           (caller-controlled call target / calldata behind the gate)
  CT_G2    a whitelist require on the target exists and removing it makes CTU v12 fire
  RE_G1    nonReentrant + an external call that hands control to the caller / receiver, followed by a state write (CEI violated)
  TOD_G1   a slippage parameter (min*Out, amountOutMin, minAmount, minShares) that is enforced (require / passed on)
  DOS_G1   a loop over a dynamic array with an external call, bounded by a length require
Counts on all local DeFi code (291 non-sealed contests + FORGE, exact-dedup, protected removed): CT_G1 154, CTU_NAT 252, RE_G1 149,
TOD_G1 147, CT_G2 1, DOS_G1 1.
"""
import os, re, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'rules_v12'))
import ctu_rules_v12 as R

CMT = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/')
GATE_MOD = re.compile(r'\b(only\w+)\b(\s*\([^)]*\))?')
GATE_REQ = re.compile(r'(require|if)\s*\([^;{]*msg\.sender[^;{]*\)\s*(;|revert\s*\w*\([^)]*\)\s*;|\{[^}]*revert[^}]*\})|\b_check\w*\s*\([^)]*\)\s*;|\bhasRole\s*\([^)]*\)')
WL = re.compile(r'require\s*\(\s*!?\s*\w*(?:whitelist|allowed|approved|trusted|isValid|registered|supported|isWhitelisted)\w*\s*[\[(][^;]*\)\s*;', re.I)
SLIP = r'\b(\w*min\w*Out\w*|amountOutMin\w*|minAmount\w*|minShares\w*)\b'


def strip_gate(t):
    b = t.find('{'); hd, bd = t[:b], t[b:]
    return GATE_MOD.sub(lambda m: '' if m.group(1).lower().startswith('only') else m.group(0), hd) + GATE_REQ.sub(' ', bd)


def classify(code):
    t = CMT.sub(' ', code); b = t.find('{')
    if b < 0: return []
    hd, bd = t[:b], t[b:]
    if not re.search(r'\b(public|external)\b', hd) or re.search(r'\b(view|pure)\b', hd): return []
    ops = set(); nat = bool(R.detect(code))
    if nat: ops.add('CTU_NAT')
    g = strip_gate(t)
    if g != t and not nat and R.detect(g): ops.add('CT_G1')
    w = hd + WL.sub(' ', bd)
    if w != t and R.detect(w): ops.add('CT_G2')
    if re.search(r'\bnonReentrant\b', hd):
        m = re.search(r'\.\s*(call\s*\{\s*value|sendValue|safeTransferETH|_safeMint|safeTransferFrom|onERC\d+Received)\s*[({]', bd)
        if m and re.search(r'^\s*\w+(\[[^\]]*\])*(\.\w+)*\s*(\+|-)?=(?!=)', bd[m.end():], re.M): ops.add('RE_G1')
    if re.search(SLIP, hd) and re.search(r'require\s*\([^;]*(>=|<)[^;]*' + SLIP + r'|' + SLIP + r'\s*\)', bd): ops.add('TOD_G1')
    if re.search(r'for\s*\([^)]*\.length', bd) and re.search(r'\.\s*(call|transfer|safeTransfer\w*|send)\s*[({]', bd) and re.search(r'require\s*\([^;]*\.length\s*(<=|<)', bd):
        ops.add('DOS_G1')
    return sorted(ops)
