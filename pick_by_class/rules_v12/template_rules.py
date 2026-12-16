"""template_rules.py (2026-12-16) - rules v12: precise function-level detectors for the token-template patterns found in the v7 kit.

Designed on the v7 kit (PREREG_agent_labels_v1 A21/A22), which is therefore a DEVELOPMENT set for these rules; they are evaluated only
on the fresh v8 kit (PREREG_v8). Input is one Solidity function's source text (comments allowed); no file access, no compilation.
Definitions follow the agent-label DEFINITIONS with A11 (approve race = TOD; dropped call/ERC20 bool = UnusedReturn).

  TOD_V12_ZERO_MIN        (not in a createPair transaction) a Uniswap-V2/V3-style router call passes literal 0 in a min-out position:
                          swapExact*ForETH*/swapExact*ForTokens* arg 1; swapExactETHFor* arg 0; addLiquidityETH args 2-3;
                          addLiquidity args 4-5; removeLiquidityETH* args 2-3; removeLiquidity args 3-4; amountOutMinimum: 0.
  TOD_V12_APPROVE_RACE    public/external ERC20 approve(address, uint; value name not *id) that sets the allowance (allowance mapping write, _approve or
                          super.approve) with no "value == 0 || allowance == 0" guard.
  RET_V12_SUCCESS_UNUSED  the bool of a low-level .call/.send is captured into a variable that is never read afterwards.
  RET_V12_CALL_BARE       a low-level .call{...}(...) / .call(...) / .send(...) used as a bare statement.
  RET_V12_ERC20_BARE      (no *id argument, no 721/nft receiver) a raw two-argument .transfer(...) or three-argument .transferFrom(...) on a token used as a bare statement.
API: detect(code) -> sorted list of pids.
"""
import re

_CMT = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/')
_STR = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
MIN_POS = [  # (regex on the method name, min-argument positions)
    (re.compile(r'^swapExact(?:Tokens|ETH|AVAX|BNB)?For(?:ETH|Tokens|AVAX|BNB)\w*$'), None),
    (re.compile(r'^addLiquidity(?:ETH|AVAX|BNB)$'), (2, 3)),
    (re.compile(r'^addLiquidity$'), (4, 5)),
    (re.compile(r'^removeLiquidity(?:ETH|AVAX|BNB)\w*$'), (2, 3)),
    (re.compile(r'^removeLiquidity$'), (3, 4)),
]


def strip(code):
    return _CMT.sub(lambda m: ' ' * len(m.group(0)) if '\n' not in m.group(0) else '\n' * m.group(0).count('\n'), code)


def _args(s, i):
    """s[i] == '(' -> list of top-level argument strings, or None if unbalanced."""
    depth, cur, out = 0, [], []
    for j in range(i, len(s)):
        ch = s[j]
        if ch in '([{': depth += 1
        if ch in ')]}': depth -= 1
        if depth == 0: out.append(''.join(cur).strip()); return out
        if ch == ',' and depth == 1: out.append(''.join(cur).strip()); cur = []
        elif j > i: cur.append(ch)
    return None


def _zero(a):
    return re.fullmatch(r'0+|0x0+|uint(?:256)?\(\s*0\s*\)', a.strip()) is not None


def zero_min(s):
    if re.search(r'\bcreatePair\s*\(', s): return False          # initial liquidity in the pair-creating transaction (no mempool victim)
    for m in re.finditer(r'\.\s*(\w+)\s*(?:\{[^{}]*\})?\s*\(', s):
        name = m.group(1)
        for rx, pos in MIN_POS:
            if not rx.match(name): continue
            a = _args(s, m.end() - 1)
            if not a: break
            if pos is None: pos = (0,) if re.match(r'^swapExact(?:ETH|AVAX|BNB)For', name) else (1,)
            if any(p < len(a) and _zero(a[p]) for p in pos): return True
            break
    return bool(re.search(r'\bamountOutMinimum\s*:\s*0\b', s))


def approve_race(s):
    m = re.search(r'\bfunction\s+approve\s*\(\s*address\s+(?:payable\s+)?\w*\s*,\s*uint\d*\s+(\w+)\s*\)([^{;]*)\{', s)
    if not m or not re.search(r'\b(?:public|external)\b', m.group(2)) or re.search(r'\b(?:view|pure)\b', m.group(2)): return False
    v, body = m.group(1), s[m.end():]
    if re.search(r'id$', v, re.I) or re.search(r'\b_?tokenApprovals\b|\bownerOf\s*\(', body): return False   # ERC721 approve(to, tokenId)
    sets = re.search(r'\b\w*allow\w*\s*\[[^\]]+\]\s*\[[^\]]+\]\s*=(?!=)', body, re.I) or re.search(r'\b_approve\s*\(|\bsuper\s*\.\s*approve\s*\(', body)
    guard = re.search(r'(?:require|if)\s*\([^;{]*\b' + re.escape(v) + r'\s*==\s*0[^;{]*\|\||(?:require|if)\s*\([^;{]*\|\|[^;{]*\b' + re.escape(v) + r'\s*==\s*0', body)
    return bool(sets) and not guard


def success_unused(s):
    for m in re.finditer(r'\(\s*bool\s+(\w+)[^)]*\)\s*=\s*[^;]*?\.\s*(?:call|send)\b[^;]*;|\bbool\s+(\w+)\s*=\s*[^;]*?\.\s*(?:call|send)\b[^;]*;|\(\s*(\w+)\s*,[^)]*\)\s*=\s*[^;]*?\.\s*call\b[^;]*;', s):
        v = m.group(1) or m.group(2) or m.group(3)
        rest = s[m.end():]
        reads = [r for r in re.finditer(r'\b' + re.escape(v) + r'\b', rest)
                 if not re.match(r'\s*(?:,[^;]*?)?\)?\s*=(?!=)', rest[r.end():])]       # a read, not a re-assignment target
        if not reads: return True
    return False


def _stmts(s):
    return re.finditer(r'(?:(?<=[;{}])|^)\s*([^;{}]*;)', s)


def call_bare(s):
    for m in _stmts(s):
        t = m.group(1).strip()
        if re.match(r'^(?:return|require|assert|if|emit|bool|\()', t) or re.match(r'^[\w.\[\]]+\s*=(?!=)', t): continue
        if re.search(r'\.\s*(?:call\s*(?:\{[^{}]*\})?\s*\(|send\s*\()', t) and not re.search(r'\.\s*(?:delegatecall|staticcall)\b', t): return True
    return False


def erc20_bare(s):
    for m in _stmts(s):
        t = m.group(1).strip()
        if re.match(r'^(?:return|require|assert|if|emit|bool|\()', t) or re.match(r'^[\w.\[\]]+\s*=(?!=)', t): continue
        mm = re.match(r'^([A-Za-z_][\w.]*(?:\([^()]*\))?(?:\[[^\]]*\])*)\s*\.\s*(transfer|transferFrom)\s*\(', t)
        if not mm or mm.group(1).startswith(('payable', 'address', 'super', 'this')) or mm.group(1).split('.')[-1].startswith('_'): continue
        a = _args(t, mm.end() - 1)
        if re.search(r'721|nft', mm.group(1), re.I) or (a and any(re.search(r'(?:^|[^a-z])(?:token)?_?ids?(?:\[|$)|Ids?(?:\[|$)', x) for x in a)): continue   # ERC721 transfers revert
        if a and len(a) == (2 if mm.group(2) == 'transfer' else 3): return True
    return False


def detect(code):
    s = _STR.sub('""', strip(code)); out = []
    if zero_min(s): out.append('TOD_V12_ZERO_MIN')
    if approve_race(s): out.append('TOD_V12_APPROVE_RACE')
    if success_unused(s): out.append('RET_V12_SUCCESS_UNUSED')
    if call_bare(s): out.append('RET_V12_CALL_BARE')
    if erc20_bare(s): out.append('RET_V12_ERC20_BARE')
    return sorted(out)


CLASS = {'TOD_V12_ZERO_MIN': 'TOD', 'TOD_V12_APPROVE_RACE': 'TOD', 'RET_V12_SUCCESS_UNUSED': 'UnusedReturn',
         'RET_V12_CALL_BARE': 'UnusedReturn', 'RET_V12_ERC20_BARE': 'UnusedReturn'}
