"""ur_typed.py (2026-12-22) - rules v13: UnusedReturn decided on the compiler's types instead of on the text.

Rules v12 (rules_v12/template_rules.py, frozen by PREREG_v8 and left unchanged) read only the function text, so they
  - fire on x.transfer(a, b) when transfer returns nothing (IERC20 declared without a bool, a vault, ...): no value is dropped;
  - miss `if (c) token.transfer(a, b);` and `bool ok = token.transfer(a, b);` with ok never read.
Here a call counts only if solc says that it returns a bool. Definition: A11 (PREREG_agent_labels_v1); it says nothing about loss.

  RET_V13_ERC20_BARE      external transfer(address,uint256) / transferFrom(address,address,uint256) returning bool, as a bare statement
  RET_V13_ERC20_UNUSED    the same call, its bool stored in a local variable that is never read
  RET_V13_CALL_BARE       low-level .call / .send as a bare statement
  RET_V13_SUCCESS_UNUSED  the bool of a low-level .call / .send stored in a local variable that is never read
No finding (abstain): the source does not compile, solc < 0.4.12 (no typed compact AST), library code, modifiers, own token
(this / address(this)), NFT-like receiver or argument names (as v12), try/catch, a result stored in a state or return variable,
and `(, bytes memory r) = a.call(..)`.

Flag RULES_V13_UR (default 0). Off: detect() returns exactly what v12 returns. On: the UnusedReturn pids come from this file only.
  facts, status = analyze({'a.sol': source})        # {'a.sol': [finding, ...]} or (None, reason) = abstain
  detect(code, in_lines(facts['a.sol'], ls, le))    # code = text of the function on lines ls..le; facts None = abstain
"""
import functools
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'rules_v12'))
import template_rules as V12

SOLC_DIR = os.path.expanduser(os.environ.get('SOLC_DIR', '~/.solcx'))      # files named solc-vX.Y.Z (py-solc-x layout)
MIN_SOLC = (0, 4, 12)
PIDS = ('RET_V13_ERC20_BARE', 'RET_V13_ERC20_UNUSED', 'RET_V13_CALL_BARE', 'RET_V13_SUCCESS_UNUSED')
CLASS = dict(V12.CLASS, **{p: 'UnusedReturn' for p in PIDS})

_ERC20 = {'transfer': re.compile(r'^function \(address,uint256\)(?: payable)? external(?: payable)? returns \(bool\)$'),
          'transferFrom': re.compile(r'^function \(address,address,uint256\)(?: payable)? external(?: payable)? returns \(bool\)$')}
_LOW_LEVEL = re.compile(r'^t_function_(?:barecall|bare|send)[_$]')                    # 'bare' = .call before solc 0.4.18
_NFT_RECEIVER = re.compile(r'721|nft', re.I)
_ID_ARG = re.compile(r'(?:^|[^a-z])(?:token)?_?ids?(?:\[|$)|Ids?(?:\[|$)')


def enabled():
    return os.environ.get('RULES_V13_UR', '0') == '1'


# ---- compiling -------------------------------------------------------------------------------------------------------------------

@functools.lru_cache(maxsize=None)
def _real_version(path):
    """The version a binary reports. File names can lie: one machine's solc-v0.5.17 is 0.5.16 (PREREG_mutation_v5)."""
    try:
        r = subprocess.run([path, '--version'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r'Version: (\d+)\.(\d+)\.(\d+)', r.stdout.decode('utf-8', 'replace'))
    return tuple(map(int, m.groups())) if m else None


def installed():
    """{version: path} for every binary in SOLC_DIR, by the version it reports."""
    out = {}
    for f in sorted(os.listdir(SOLC_DIR) if os.path.isdir(SOLC_DIR) else []):
        v = _real_version(os.path.join(SOLC_DIR, f)) if re.fullmatch(r'solc-v\d+\.\d+\.\d+', f) else None
        if v and v >= MIN_SOLC:
            out[v] = os.path.join(SOLC_DIR, f)
    return out


def _satisfies(v, spec):
    """npm-style range as used in pragma lines: `||`, spaces = and, ^ ~ >= <= > < =, `a - b`."""
    for alt in spec.split('||'):
        alt = re.sub(r'(\d[\d.]*)\s+-\s+(\d[\d.]*)', r'>=\1 <=\2', alt)
        ok = True
        for op, num in re.findall(r'(\^|~|>=|<=|>|<|=)?\s*v?(\d+(?:\.\d+)*)', alt):
            n = [int(x) for x in num.split('.')]
            w = tuple((n + [0, 0])[:3])
            if op == '^':
                hi = (w[0] + 1, 0, 0) if w[0] else ((0, w[1] + 1, 0) if w[1] or len(n) < 3 else (0, 0, w[2] + 1))
                ok &= w <= v < hi
            elif op == '~' or (op in ('', '=') and len(n) < 3):
                ok &= w <= v < ((w[0], w[1] + 1, 0) if len(n) > 1 else (w[0] + 1, 0, 0))
            elif op == '>=': ok &= v >= w
            elif op == '<=': ok &= v <= w
            elif op == '>': ok &= v > w
            elif op == '<': ok &= v < w
            else: ok &= v == w
        if ok:
            return True
    return False


def candidate_versions(sources, compiler=None):
    """Installed versions to try, best first: the recorded compiler, else the newest and the oldest that fit every pragma."""
    have = installed()
    m = re.search(r'(\d+)\.(\d+)\.(\d+)', compiler or '')
    if m and tuple(map(int, m.groups())) in have:
        return [tuple(map(int, m.groups()))]
    specs = [s for t in sources.values() for s in re.findall(r'\bpragma\s+solidity\s+([^;]+);', V12.strip(t))]
    fit = sorted((v for v in have if all(_satisfies(v, s) for s in specs)), reverse=True)
    return fit[:1] + fit[-1:] if len(fit) > 1 else fit


def _solc(version, sources, remappings, timeout):
    req = {'language': 'Solidity', 'sources': {n: {'content': t} for n, t in sources.items()},
           'settings': {'remappings': list(remappings), 'outputSelection': {'*': {'': ['ast']}}}}
    try:
        r = subprocess.run([installed()[version], '--standard-json'], input=json.dumps(req).encode('utf-8', 'replace'),
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout)
        out = json.loads(r.stdout.decode('utf-8', 'replace'))
    except (subprocess.TimeoutExpired, ValueError, OSError) as e:
        return None, type(e).__name__
    errs = [e for e in out.get('errors', []) if e.get('severity') == 'error']
    if errs:
        return None, errs[0].get('type', 'error')
    asts = {n: s.get('ast') for n, s in out.get('sources', {}).items()}
    if set(sources) - set(asts) or any(not isinstance(a, dict) or a.get('nodeType') != 'SourceUnit' for a in asts.values()):
        return None, 'no_ast'
    return asts, 'ok'


def analyze(sources, compiler=None, remappings=(), timeout=120):
    """{file name: source} -> ({file name: [finding]}, 'ok X.Y.Z'), or (None, reason) when there are no types to decide on."""
    why = 'no_solc_for_pragma'
    for v in candidate_versions(sources, compiler):
        asts, why = _solc(v, sources, remappings, timeout)
        if asts:
            return {n: findings(asts[n], sources[n]) for n in sources}, 'ok %d.%d.%d' % v
    return None, why


# ---- the rule --------------------------------------------------------------------------------------------------------------------

def _walk(n):
    if isinstance(n, dict):
        if 'nodeType' in n:
            yield n
        for k, v in n.items():
            if k != 'typeDescriptions' and isinstance(v, (dict, list)):
                yield from _walk(v)
    elif isinstance(n, list):
        for x in n:
            yield from _walk(x)


def _callee(call):
    """The member access behind f(..), f{value: v}(..) and f.value(v).gas(g)(..)."""
    e = call.get('expression') or {}
    while True:
        if e.get('nodeType') == 'FunctionCallOptions':
            e = e['expression']
        elif e.get('nodeType') == 'FunctionCall' and e['expression'].get('nodeType') == 'MemberAccess' and e['expression'].get('memberName') in ('value', 'gas'):
            e = e['expression']['expression']
        else:
            return e


def _is_self(e):
    while e.get('nodeType') == 'FunctionCall' and e.get('kind') == 'typeConversion' and len(e.get('arguments') or []) == 1:
        e = e['arguments'][0]
    return e.get('nodeType') == 'Identifier' and e.get('name') == 'this'


def _kind(call, text):
    """'ERC20' or 'CALL' when solc types the call as returning a bool that A11 asks about, else None."""
    if not isinstance(call, dict) or call.get('nodeType') != 'FunctionCall' or call.get('kind') != 'functionCall':
        return None
    if _LOW_LEVEL.match((call['expression'].get('typeDescriptions') or {}).get('typeIdentifier') or ''):
        return 'CALL'
    c = _callee(call)
    sig = _ERC20.get(c.get('memberName')) if c.get('nodeType') == 'MemberAccess' else None
    if not sig or not sig.match((c.get('typeDescriptions') or {}).get('typeString') or ''):
        return None
    if _is_self(c['expression']) or _NFT_RECEIVER.search(text(c['expression'])) or any(_ID_ARG.search(text(a)) for a in call['arguments']):
        return None
    return 'ERC20'


def _is_read(fn, var):
    """Is local variable `var` used in fn, other than as an assignment target or a bare `var;` statement?"""
    skip = set()
    for n in _walk(fn['body']):
        if n['nodeType'] == 'Assignment' and n.get('operator') == '=':
            lhs = n['leftHandSide']
            skip |= {id(x) for x in ((lhs.get('components') or []) if lhs['nodeType'] == 'TupleExpression' else [lhs])}
        elif n['nodeType'] == 'ExpressionStatement':
            skip.add(id(n['expression']))
    for n in _walk(fn['body']):
        if n['nodeType'] == 'Identifier' and n.get('referencedDeclaration') == var and id(n) not in skip:
            return True
        if n['nodeType'] == 'InlineAssembly' and re.search(r'"declaration": %d\b' % var, json.dumps(n.get('externalReferences'))):
            return True
    return False


def _balance_compared(fn, st, call, text):
    """Is the same `token.balanceOf(x)` read before and after the transfer? Then a failed transfer shows up as an unchanged balance:
    the function reverts or credits nothing, which the definition does not count ("calls whose failure reverts anyway")."""
    start, length = map(int, st['src'].split(':')[:2])
    token = re.sub(r'\s+', '', text(_callee(call)['expression']))
    before, after = set(), set()
    for n in _walk(fn['body']):
        if n['nodeType'] == 'FunctionCall' and _callee(n).get('memberName') == 'balanceOf':
            if re.sub(r'\s+', '', text(_callee(n)['expression'])) == token:
                at = int(n['src'].split(':')[0])
                (before if at < start else after if at >= start + length else set()).add(re.sub(r'\s+', '', text(n)))
    return bool(before & after)


def _stored_in(st, local):
    """-> (call, id of the local variable that receives its first return value) for a declaration or an assignment statement."""
    if st['nodeType'] == 'VariableDeclarationStatement':
        ids = st.get('assignments') or [d and d['id'] for d in st.get('declarations') or []]
        ids = ids or [None]
        return st.get('initialValue'), ids[0]
    e = st.get('expression') or {}
    if st['nodeType'] == 'ExpressionStatement' and e.get('nodeType') == 'Assignment' and e.get('operator') == '=':
        lhs = e['leftHandSide']
        first = (lhs.get('components') or [None])[0] if lhs['nodeType'] == 'TupleExpression' else lhs
        if first and first.get('nodeType') == 'Identifier' and first.get('referencedDeclaration') in local:
            return e['rightHandSide'], first['referencedDeclaration']
    return None, None


def findings(ast, source):
    """-> [{'pid', 'line', 'contract', 'function'}] for one typed SourceUnit."""
    raw = source.encode('utf-8', 'replace')                                 # solc offsets count bytes

    def text(n):
        a, k = map(int, n['src'].split(':')[:2])
        return raw[a:a + k].decode('utf-8', 'replace')

    out = []
    for con in ast.get('nodes', []):
        if con.get('nodeType') != 'ContractDefinition' or con.get('contractKind') != 'contract':
            continue
        for fn in con.get('nodes', []):
            if fn.get('nodeType') != 'FunctionDefinition' or not fn.get('body'):
                continue
            local = {n['id'] for n in _walk(fn['body']) if n['nodeType'] == 'VariableDeclaration'}
            for st in _walk(fn['body']):
                if st['nodeType'] not in ('ExpressionStatement', 'VariableDeclarationStatement'):
                    continue
                pid = None
                bare = _kind(st.get('expression'), text) if st['nodeType'] == 'ExpressionStatement' else None
                if bare:
                    pid = 'RET_V13_%s_BARE' % bare
                else:
                    call, var = _stored_in(st, local)
                    kind = _kind(call, text) if var is not None else None
                    if kind and not _is_read(fn, var):
                        pid = 'RET_V13_ERC20_UNUSED' if kind == 'ERC20' else 'RET_V13_SUCCESS_UNUSED'
                if pid and pid.startswith('RET_V13_ERC20') and _balance_compared(fn, st, st['expression'] if bare else call, text):
                    pid = None
                if pid:
                    out.append(dict(pid=pid, line=raw.count(b'\n', 0, int(st['src'].split(':')[0])) + 1, contract=con['name'],
                                    function=fn.get('name') or fn.get('kind') or ''))
    return out


def in_lines(facts, ls, le):
    return None if facts is None else [f for f in facts if ls <= f['line'] <= le]


def detect(code, facts=None, on=None):
    """v12's detect() with the flag off. With it on, UnusedReturn pids come from `facts`; None (nothing compiled) gives none."""
    old = V12.detect(code)
    if not (enabled() if on is None else on):
        return old
    return sorted([p for p in old if V12.CLASS[p] != 'UnusedReturn'] + list({f['pid'] for f in facts or []}))
