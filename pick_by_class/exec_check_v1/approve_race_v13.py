"""TOD_V13_APPROVE_RACE: the ERC20 approve race (definition A11), stricter than TOD_V12_APPROVE_RACE.

rules_v12 recognises only guards written `value == 0 || allowance == 0`. It alerts on the equivalent
`if (value != 0 && allowance != 0) revert()`, on `require(allowance == 0)`, on approve functions that add to the allowance, and on
`super.approve(...)`, where the guard may sit in the parent. This version alerts only when the function itself overwrites the
allowance with the caller's value and never reads the current allowance. Everything else is an abstention, not a "safe" verdict.

Input: the source text of one function. API: detect(code) -> bool. Pair it with approve_race_exec.py, which confirms the behaviour.
"""
import re

_CMT = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/')
_HEAD = re.compile(r'\bfunction\s+approve\s*\(\s*address\s+(?:payable\s+)?\w*\s*,\s*uint\d*\s+(\w+)\s*\)([^{;]*)\{')
_ALLOW = r'\w*(?:allow|approv)\w*'
_SLOT = _ALLOW + r'\s*\[[^\]]+\]\s*\[[^\]]+\]'


def detect(code):
    s = _CMT.sub(' ', code)
    m = _HEAD.search(s)
    if not m or re.search(r'\b(?:private|internal|view|pure|constant)\b', m.group(2)): return False
    v, body = re.escape(m.group(1)), s[m.end():]
    if re.search(r'id$', m.group(1), re.I) or re.search(r'\bownerOf\s*\(|\b_?tokenApprovals\b', body): return False      # ERC721
    if re.search(r'\bsuper\s*\.|\.\s*\w*[aA]pprove\w*\s*\(|\.\s*delegatecall\b', body): return False                      # behaviour lives elsewhere
    write = re.compile(r'\b' + _SLOT + r'\s*=\s*' + v + r'\s*;', re.I)
    internal = re.compile(r'\b_approve\s*\(\s*(?:msg\.sender|_msgSender\(\)|\w+)\s*,\s*\w+\s*,\s*' + v + r'\s*\)\s*;')
    if not (write.search(body) or internal.search(body)): return False
    rest = internal.sub(' ', write.sub(' ', body))
    rest = re.sub(r'\b(?:emit\s+)?Approval\s*\([^;]*\)\s*;', ' ', rest)
    return not re.search(r'\b' + _SLOT + r'|\b' + _ALLOW + r'\s*\(', rest, re.I)          # any other look at the allowance: abstain
