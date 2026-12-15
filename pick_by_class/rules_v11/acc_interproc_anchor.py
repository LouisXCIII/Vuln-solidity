r"""acc_interproc_anchor.py - G85. The ANCHOR-layer entry of G84's analysis across functions and contracts.

The analyzer sees one file and one function at a time; ctx_interproc_acc needs the project. This module builds the
Project for the file being analysed - its own (cleaned) text plus every file it imports, followed recursively through
relative paths and the nearest node_modules / lib directory - once per file, and answers, for one function's start
line, the defects found in that function (G84's, and G83's intra-procedural ones on the file itself) and the line of the statement that makes each one (for an effect reached
through an internal callee, the call site in this function). Anchors only (tier C): candidates for the model, never
a positive label - G84 measured no out-of-sample label gain, and the yardstick of this layer is REACH on real
exploits (dfhl_mech_v1) at the cost of extra anchors on code where nothing is wrong.

  RULES_ACC_INTERPROC=1   turn the family on (off by default; env_prod.sh decides)
  ANCHOR_ORIGIN_ROOT      where the analysed file really lives, for harnesses that hand the analyzer a temporary copy
"""
import hashlib
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

INTERPROC = {'DF_UNAUTH_MINT', 'DF_GUARDVAR_WRITE', 'DF_UNVALIDATED_CALLBACK'}        # G84, across functions / contracts
INTRA = {'DF_UNAUTH_PAYOUT', 'DF_THIRDPARTY_SPEND', 'DF_UNTRUSTED_CREDIT'}            # G83, one function body
CTU = {'DF_ARBITRARY_CALL'}                                                         # G86, CallToUnknown
G87 = {'DF_UNGUARDED_SETTER', 'DF_ACT_FOR_PARAM'}                                    # G87, AccessControl
REEN = {'DF_REENTRANT_HOOK', 'DF_REENTRANT_TOKEN', 'DF_STALE_EXPOSED', 'DF_READONLY_PRICE', 'DF_ERC777_SENDER', 'DF_FLASH_UNLOCKED'}                                                       # G88, Reentrancy
TOD = {'DF_SANDWICHABLE_SWAP'}                                                     # G89, TOD
# G92: system-level lift over an OtherLogic control (dfhl_mech_v2/system_reach.py): DF_REENTRANT_TOKEN 0.4 (fires more on
# price-manipulation systems than on reentrancy ones; never reached a real reentrancy entry) - removed from the anchors.
# DF_UNAUTH_PAYOUT lift 0.5 kept: the only detector reaching Pledge / YodlRouter / SwarmMarkets at the entry (yardstick veto).
KEEP = (INTERPROC | INTRA | CTU | G87 | REEN | TOD) - {'DF_REENTRANT_TOKEN'}
# G86: the class each anchor stands for. A caller-supplied contract that the victim calls and then trusts is the
# CallToUnknown mechanism (dfhl_mech_v1's definition; Atzei et al. "call to the unknown"), not AccessControl - so is a
# call whose callee and function the caller both choose. The rest is AccessControl (WeakAccessMod).
VULN_TYPE = {'DF_ARBITRARY_CALL': 'CallToUnknown', 'DF_UNTRUSTED_CREDIT': 'CallToUnknown', 'DF_REENTRANT_HOOK': 'Reentrancy', 'DF_REENTRANT_TOKEN': 'Reentrancy', 'DF_STALE_EXPOSED': 'Reentrancy', 'DF_READONLY_PRICE': 'Reentrancy', 'DF_ERC777_SENDER': 'Reentrancy', 'DF_FLASH_UNLOCKED': 'Reentrancy',
             'DF_SANDWICHABLE_SWAP': 'TransactionOrderDependence'}


def vuln_type(pid):
    return VULN_TYPE.get(pid, 'WeakAccessMod')
MAX_FILES = 60
IMPORT = re.compile(r'''^\s*import\s+(?:[^;'"]*?\s+from\s+)?["']([^"']+)["']''', re.M)

_cache = {}


def _flat(logical):
    """Verified sources saved one directory deep: '@openzeppelin/contracts/x/Y.sol' -> '_openzeppelin_contracts_x_Y.sol'."""
    return re.sub(r'[@/\\]', '_', logical.lstrip('./'))


def _resolve(spec, cur_dir, cur_logical):
    """-> (path, logical path) or (None, None). Tries the file system as written (relative to the file, or a package
    under the nearest node_modules / lib / ancestor), then the flattened name of the logical path in an ancestor."""
    if spec.startswith('.'):
        p = os.path.normpath(os.path.join(cur_dir, spec))
        logical = os.path.normpath(os.path.join(os.path.dirname(cur_logical), spec)) if cur_logical else None
        if os.path.isfile(p):
            return p, logical
    else:
        logical = spec
    d = cur_dir
    for _ in range(8):
        cands = [] if spec.startswith('.') else [os.path.join(d, base, spec) for base in ('node_modules', 'lib', '')]
        if logical:
            cands.append(os.path.join(d, _flat(logical)))
        for p in cands:
            if os.path.isfile(p):
                return p, logical
        nd = os.path.dirname(d)
        if nd == d:
            break
        d = nd
    return None, None


def collect_files(origin, text):
    """-> [(path, text)]: the file itself first (with the text the analyzer sees), then its imports, transitively."""
    out, seen = [(origin, text)], {os.path.abspath(origin)}
    todo = [(origin, text, None)]
    while todo and len(out) < MAX_FILES:
        path, t, logical = todo.pop(0)
        for spec in IMPORT.findall(t):
            p, lg = _resolve(spec, os.path.dirname(os.path.abspath(path)), logical)
            if p is None or os.path.abspath(p) in seen:
                continue
            seen.add(os.path.abspath(p))
            try:
                tt = open(p, encoding='utf-8', errors='surrogateescape').read()
            except OSError:
                continue
            out.append((p, tt))
            todo.append((p, tt, lg))
    return out


def file_anchors(origin, text):
    """-> {function start line: [(pid, statement line)]} for the functions defined in `origin`."""
    key = (os.path.abspath(origin), hashlib.sha1(text.encode('utf-8', 'surrogateescape')).hexdigest())
    if key in _cache:
        return _cache[key]
    from ctx_interproc_acc import Project
    files = collect_files(origin, text)
    P = Project(files)
    res = {}
    for (path, fline), defects in P.analyse().items():
        if path != origin:
            continue
        at = P.anchor_at.get((path, fline), {})
        for pid in sorted(defects & KEEP):
            res.setdefault(fline, []).append((pid, at.get(pid) or fline))
    # G83's intra-procedural detectors on the file's own AST (they need no other file)
    from ctx_ast import get_ast
    from ctx_dataflow_acc import analyse_file
    ast, _v = get_ast(text, origin)
    if ast:
        at = {}
        for fline, defects in analyse_file(ast, text.encode('utf-8', 'surrogateescape'), at).items():
            have = {p for p, _l in res.get(fline, [])}
            for pid in sorted((defects & KEEP) - have):
                res.setdefault(fline, []).append((pid, at.get(fline, {}).get(pid) or fline))
    if len(_cache) > 64:
        _cache.clear()
    _cache[key] = res
    return res
