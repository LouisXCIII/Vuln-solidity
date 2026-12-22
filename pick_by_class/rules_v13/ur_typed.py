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
`(, bytes memory r) = a.call(..)`, `if (a.send(v)) {}`, and a call whose effect on a balance is tested
afterwards or credited as measured (_balance_tested), or followed by assembly that reads returndata.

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


_SPDX = re.compile(r'SPDX-License-Identifier:')


def _solc(version, sources, remappings, timeout):
    # solc >= 0.6.8 refuses a flattened file with several SPDX lines; the same length keeps the offsets
    sources = {n: _SPDX.sub('SPDX-License-Identifier.', t) for n, t in sources.items()}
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
            e = n['expression']
            while e['nodeType'] == 'TupleExpression' and len(e.get('components') or []) == 1:
                e = e['components'][0]
            skip.add(id(e))
    for n in _walk(fn['body']):
        if n['nodeType'] == 'Identifier' and n.get('referencedDeclaration') == var and id(n) not in skip:
            return True
        if n['nodeType'] == 'InlineAssembly' and re.search(r'"declaration": %d\b' % var, json.dumps(n.get('externalReferences'))):
            return True
    return False


_FLIP = {'<': '>', '<=': '>=', '>': '<', '>=': '<=', '==': '==', '!=': '!='}
_NEGATE = {'<': '>=', '<=': '>', '>': '<=', '>=': '<', '==': '!=', '!=': '=='}
_SUBTRACTS = re.compile(r'^_*(?:safe_?)?(?:sub(?:tract)?|minus|diff(?:erence)?)(?:_?u?int)?\d*$', re.I)      # sub, sub256, safeSub, ...


_MOVES = ('transfer', 'transferFrom', 'safeTransfer', 'safeTransferFrom', 'call', 'send')


def _assigned(n):
    """(variable, value) for `T x = value;` and `x = value`, else (None, None)."""
    if n['nodeType'] == 'VariableDeclarationStatement' and len(n.get('declarations') or []) == 1 and n['declarations'][0]:
        return n['declarations'][0]['id'], n.get('initialValue')
    if n['nodeType'] == 'Assignment' and n.get('operator') == '=' and n['leftHandSide']['nodeType'] == 'Identifier':
        return n['leftHandSide'].get('referencedDeclaration'), n['rightHandSide']
    return None, None


def _feeds_transfer(fn, read, end):
    """Does the value of the node `read` reach a transfer that starts before offset `end`?"""
    at, tainted = (lambda n: int(n['src'].split(':')[0])), set()
    has = lambda n: any(x is read or (x['nodeType'] == 'Identifier' and x.get('referencedDeclaration') in tainted) for x in _walk(n))
    size = -1
    while size != len(tainted):
        size = len(tainted)
        tainted |= {var for var, value in map(_assigned, _walk(fn['body'])) if var and value and has(value)}
    return any(n['nodeType'] == 'FunctionCall' and at(read) <= at(n) + int(n['src'].split(':')[1]) and at(n) < end
               and _callee(n).get('memberName') in _MOVES and has(n) for n in _walk(fn['body']))


def _only_reverts(st):
    body = st.get('statements') or [] if st and st['nodeType'] in ('Block', 'UncheckedBlock') else [st] if st else []
    if len(body) != 1:
        return False
    if body[0]['nodeType'] in ('Throw', 'RevertStatement'):
        return True
    return body[0]['nodeType'] == 'ExpressionStatement' and (body[0]['expression'].get('expression') or {}).get('name') == 'revert'


def _conditions(fn):
    """(comparison, operator that holds when the function goes on, does a false comparison revert?) for require, assert and if."""
    def parts(e, op):
        if e['nodeType'] == 'TupleExpression' and len(e.get('components') or []) == 1:
            yield from parts(e['components'][0], op)
        elif e['nodeType'] == 'BinaryOperation' and e['operator'] == op:
            yield from parts(e['leftExpression'], op)
            yield from parts(e['rightExpression'], op)
        elif e['nodeType'] == 'BinaryOperation' and e['operator'] in _FLIP:
            yield e

    for n in _walk(fn['body']):
        if n['nodeType'] == 'FunctionCall' and (n.get('expression') or {}).get('name') in ('require', 'assert') and n['arguments']:
            for c in parts(n['arguments'][0], '&&'):
                yield c, c['operator'], True
        elif n['nodeType'] == 'IfStatement':
            reverts = _only_reverts(n['trueBody'])
            for c in parts(n['condition'], '||' if reverts else '&&'):
                yield c, _NEGATE[c['operator']] if reverts else c['operator'], reverts


def _balance_tested(fn, st, call, kind, text, helpers):
    """Does the function look at a balance after the call in a way that catches a failure? Then a failed call reverts or credits
    nothing, which the definition does not count ("calls whose failure reverts anyway", "goes on as if it succeeded"). A failure
    leaves the receiver with too little and the payer with too much, so only these count:
      - what the receiver gained (after - before) or the payer lost (before - after);
      - a balance read after the call and tested in require / assert / if: `== x`; or, where a false test reverts, a lower bound on
        the receiver's balance or an upper bound on the payer's; or `after > before` of the receiver, `after < before` of the payer.
    `== x` does not count when the balance was already read again after the call and that value sets the amount of a transfer before
    the test: the later transfers then move whatever the failed call left behind.
    ERC20: `token.balanceOf(x)` on the same token text, or a call of a function in `helpers` (ids of functions that read one).
    CALL: `x.balance` of an address."""
    squeeze = lambda n: re.sub(r'\s+', '', text(n))
    account = lambda t: re.sub(r'^(?:(?:address|payable|uint160)\()+|\)+$', '', t)
    start, length = map(int, st['src'].split(':')[:2])
    target, args = squeeze(_callee(call)['expression']), call['arguments']
    if kind == 'ERC20':
        payer, receiver = ('this', squeeze(args[0])) if len(args) == 2 else (squeeze(args[0]), squeeze(args[1]))
    else:
        payer, receiver = 'this', target
    reads = {}                                                              # id(node) -> (text of the read, 'before' / 'after', account)
    for n in _walk(fn['body']):
        at, of = int(n['src'].split(':')[0]), None
        if kind == 'ERC20' and n['nodeType'] == 'FunctionCall':
            c = _callee(n)
            if c.get('memberName') == 'balanceOf' and squeeze(c['expression']) == target and n['arguments']:
                of = account(squeeze(n['arguments'][0]))
            elif c.get('referencedDeclaration') in helpers:
                of = 'this'
        elif kind == 'CALL' and n['nodeType'] == 'MemberAccess' and n.get('memberName') == 'balance':
            if re.match(r't_(?:address|contract)', (n['expression'].get('typeDescriptions') or {}).get('typeIdentifier') or ''):
                of = account(squeeze(n['expression']))
        if of is not None and not start <= at < start + length:
            reads[id(n)] = squeeze(n), 'before' if at < start else 'after', of
    for key, of in {(k, a) for k, _, a in reads.values()}:
        held = {'before': set(), 'after': set()}                            # local variables that hold the value
        source = {}                                                         # variable -> ids of the reads it was assigned from
        is_read = lambda x, when: reads.get(id(x), ('', ''))[:2] == (key, when)

        def has(n, when):
            return any(is_read(x, when) or (x['nodeType'] == 'Identifier' and x.get('referencedDeclaration') in held[when]) for x in _walk(n))

        for n in _walk(fn['body']):
            var, value = _assigned(n)
            for when in held:
                found = [x for x in _walk(value) if is_read(x, when)] if var and value else []
                if found:
                    held[when].add(var)
                    source.setdefault(var, set()).update(map(id, found))
        for n in _walk(fn['body']):
            if n['nodeType'] == 'BinaryOperation' and n['operator'] == '-':
                sides = [n['leftExpression'], n['rightExpression']]
            elif n['nodeType'] == 'FunctionCall' and _SUBTRACTS.match(_callee(n).get('memberName') or _callee(n).get('name') or ''):
                sides = [_callee(n).get('expression')] + n['arguments']
            else:
                continue
            gained, lost = (any(has(x, a) and has(y, b) for k, x in enumerate(sides) for y in sides[k + 1:])
                            for a, b in (('after', 'before'), ('before', 'after')))
            if gained and of != account(payer) or lost and of != account(receiver):
                return True
        for c, op, reverts in _conditions(fn):
            end = int(c['src'].split(':')[0])
            if end < start:
                continue
            for bal, other, o in ((c['leftExpression'], c['rightExpression'], op), (c['rightExpression'], c['leftExpression'], _FLIP[op])):
                if not has(bal, 'after'):
                    continue
                if o == '==':
                    own = {id(x) for x in _walk(bal)}.union(*(source.get(x.get('referencedDeclaration'), ()) for x in _walk(bal)))
                    if not any(id(x) in reads and id(x) not in own and is_read(x, 'after') and _feeds_transfer(fn, x, end) for x in _walk(fn['body'])):
                        return True
                elif (reverts and squeeze(other) != '0' or o in ('>', '<') and has(other, 'before')) and (
                        o in ('>', '>=') and of == account(receiver) or o in ('<', '<=') and of == account(payer)):
                    return True
    return False


def _returndata_read(fn, st, text):
    """Assembly after the call that looks at returndata: SafeERC20 written by hand. Whether it checks the bool is not decided here."""
    end = sum(map(int, st['src'].split(':')[:2]))
    return any(n['nodeType'] == 'InlineAssembly' and int(n['src'].split(':')[0]) >= end and re.search(r'\breturndata(?:size|copy)\b', text(n))
               for n in _walk(fn['body']))


def _dropped(e):
    """The calls whose value a bare expression statement drops: `f()`, `(f())`, `c ? f() : g()`, `c && f()`."""
    if isinstance(e, dict):
        if e['nodeType'] == 'TupleExpression' and len(e.get('components') or []) == 1:
            yield from _dropped(e['components'][0])
        elif e['nodeType'] == 'Conditional':
            yield from _dropped(e['trueExpression'])
            yield from _dropped(e['falseExpression'])
        elif e['nodeType'] == 'BinaryOperation' and e['operator'] in ('&&', '||'):
            yield from _dropped(e['rightExpression'])                       # the left bool decides whether the right side runs
        else:
            yield e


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

    helpers = {f['id'] for f in _walk(ast) if f['nodeType'] == 'FunctionDefinition' and f.get('body')
               and any(n['nodeType'] == 'MemberAccess' and n.get('memberName') == 'balanceOf' for n in _walk(f['body']))
               and re.search('balance', f.get('name') or '', re.I)}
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
                if st['nodeType'] == 'ExpressionStatement':
                    hits = [('BARE', k, c) for c in _dropped(st.get('expression')) for k in [_kind(c, text)] if k]
                else:
                    hits = []
                if not hits:
                    call, var = _stored_in(st, local)
                    kind = _kind(call, text) if var is not None else None
                    if kind and not _is_read(fn, var):
                        hits = [('UNUSED', kind, call)]
                for how, kind, call in hits:
                    if _balance_tested(fn, st, call, kind, text, helpers) or _returndata_read(fn, st, text):
                        continue
                    pid = 'RET_V13_SUCCESS_UNUSED' if (how, kind) == ('UNUSED', 'CALL') else 'RET_V13_%s_%s' % (kind, how)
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
