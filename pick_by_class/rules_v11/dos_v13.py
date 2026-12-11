r"""dos_v13.py - DoS by strict equality on the contract's own balance (vocabulary from Slither's
incorrect-equality; G64).

Mechanism. `require(token.balanceOf(address(this)) == 0)` / `require(address(this).balance == expected)`:
anyone can move the contract's balance - a token transfer, or ETH forced in by selfdestruct / coinbase -
so the equality can be made permanently false and every call that needs it reverts. Found reading the
DAppSCAN DoS gold only Slither caught (AvalaunchSale.depositTokens). Slither's detector also covers
timestamps and other strict equalities; only the balance case is the DoS mechanism, so only it is taken.

  DOS_V13_STRICT_BAL_REQ  the equality is inside require / assert: the call reverts
  DOS_V13_STRICT_BAL_IF   the equality is an if condition: behaviour switches, a revert is not certain
Flag RULES_DOS_V13 (default off until measured).
"""
import os, re
from acc_v11 import split_decl

BAL = r'(?:\.\s*balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)|address\s*\(\s*this\s*\)\s*\.\s*balance\b|\bthis\s*\.\s*balance\b)'
EQ = r'(?:==|!=)'
_COND = r'[^;{}]*?'
REQ = re.compile(r'\b(?:require|assert)\s*\(' + _COND + r'(?:' + BAL + r'\s*' + EQ + r'|' + EQ + r'\s*[^;{}<>]*?' + BAL + r')')
IFC = re.compile(r'\bif\s*\(' + _COND + r'(?:' + BAL + r'\s*' + EQ + r'|' + EQ + r'\s*[^;{}<>&|]*?' + BAL + r')')
KEEP = frozenset()            # set after measurement


def fires(body):
    out = set()
    if os.environ.get('RULES_DOS_V13', '0') != '1':
        return out
    decl, rest = split_decl(body)
    if REQ.search(rest):
        out.add('DOS_V13_STRICT_BAL_REQ')
    if IFC.search(rest):
        out.add('DOS_V13_STRICT_BAL_IF')
    return out


def fires_kept(body):
    return fires(body) & (KEEP or frozenset({'DOS_V13_STRICT_BAL_REQ', 'DOS_V13_STRICT_BAL_IF'}))


def anchors(body):
    out = []
    decl, rest = split_decl(body)
    for pid in sorted(fires_kept(body)):
        m = (REQ if pid.endswith('REQ') else IFC).search(rest)
        out.append((pid, body.count('\n', 0, len(decl) + m.start())))
    return out
