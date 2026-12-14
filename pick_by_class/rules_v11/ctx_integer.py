r"""ctx_integer.py - G71. IntegerOU context: can the CALLER drive a raw + - * past its bound?

An IntegerOU rule firing (raw arithmetic below 0.8 or in unchecked) is labelled only if, in a public/external
function that is not a constructor/initializer, some raw operation has a caller-controlled operand (a parameter
or a local derived from one; msg.value and locals derived only from it are bounded) that is
  - for + and *: not bounded (no comparison where it stands alone on one side, x <= CAP / X >= x), and the
    operation is not protected (a check containing the same sum with < or >, or a / a == b for products);
  - for -: not bounded above by any comparison (by the supply invariant that covers totalSupply -= v after
    balance >= v) and not protected by a >= b / b <= a.
Conditions include require/assert/if/while and `bool x = <comparison>;` locals, with simple aliases
(`uint a = b[i];`) substituted. Measured in ROOTCAUSE_LEDGER G71 (ext_tools/int_context.py).
"""
import re
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from ctx_provenance import params
from acc_v11 import split_decl


OPERAND = r'[A-Za-z_][\w.]*(?:\[[^\]\n]{0,60}\])*(?:\([^()\n]{0,60}\))?'
ARITH = re.compile(r'(' + OPERAND + r')\s*([+\-*])\s*(?![=+\-])(' + OPERAND + r')|(' + OPERAND + r')\s*([+\-*])=\s*([^;]+)')
CHECK = re.compile(r'\b(?:require|assert)\s*\([^;]*(?:\+[^;]*>=|>=[^;]*\+|/[^;]*==|==[^;]*/|-[^;]*<=|<=[^;]*-|'
                   r'<=\s*(?:MAX|max|type\s*\(\s*uint)|>\s*0\s*&&)')
IDS = re.compile(r'(?<![\w.])([A-Za-z_]\w*)')


COND = re.compile(r'\b(?:require|assert|if|while)\s*\(')
NORM = lambda x: re.sub(r'\s+', '', x or '')


BOOLDEF = re.compile(r'\bbool\s+([A-Za-z_]\w*)\s*=\s*([^;]+);')
ALIAS = re.compile(r'\b(?:u?int\d*|address)\s+([A-Za-z_]\w*)\s*=\s*([A-Za-z_][\w.]*(?:\[[^\]\n]{0,60}\])*)\s*;')


def conditions_before(rest, pos):
    """normalized text of every require/assert/if/while condition that starts before pos, plus (G71) the
    right-hand side of every `bool x = <comparison>;` before pos, with simple aliases (`uint a = b[i];`)
    written both ways so a check on the alias protects the original."""
    out = []
    for m in COND.finditer(rest[:pos]):
        d, i = 1, m.end()
        while i < len(rest) and d:
            d += {'(': 1, ')': -1}.get(rest[i], 0); i += 1
        out.append(NORM(rest[m.end():i - 1]))
    out += [NORM(m.group(2)) for m in BOOLDEF.finditer(rest[:pos]) if re.search(r'[<>]=?|==', m.group(2))]
    for m in ALIAS.finditer(rest[:pos]):
        al, orig = NORM(m.group(1)), NORM(m.group(2))
        out += [re.sub(r'(?<![\w.])' + re.escape(al) + r'(?![\w\[])', orig, c) for c in out if al in c]
    return out


def protected(op, a, b, conds):
    a, b = NORM(a), NORM(b)
    for c in conds:
        if op == '-':
            if any(x in c for x in (a + '>=' + b, a + '>' + b, b + '<=' + a, b + '<' + a)): return True
        elif op == '+':
            if (a + '+' + b) in c and ('>' in c or '<' in c): return True
            if (b + '+' + a) in c and ('>' in c or '<' in c): return True
        elif op == '*':
            if ('/' + a + '==' + b) in c or ('/' + b + '==' + a) in c or ('/' + a + ')==' + b) in c: return True
    return False


def exploitable_ops_v3(func_text, fctx):
    """Read 15 cve FPs of v2: internal/private/pure helpers (params come from the contract's own code), and
    operands already bounded - msg.value (< 2^87 wei in existence), a param compared to a balance before use
    (bounded by supply), totalSupply -= v after balance >= v (supply >= any balance). So:
      - only public/external functions; their params (and locals from them) are the caller's values
      - for + and *, an operand that appears in ANY comparison before the op is bounded; msg.value is bounded
      - for -, the subtrahend must be caller-controlled and the op unprotected (as v2)"""
    decl, rest = split_decl(func_text)
    if re.search(r'\b(internal|private|pure|view)\b', decl) or not re.search(r'\b(public|external)\b|function\s*\(', decl):
        # 0.4 functions without a visibility keyword are public
        if re.search(r'\b(internal|private|pure|view)\b', decl):
            return 0
    fn = re.search(r'\bfunction\s+(\w+)', decl)
    if re.match(r'\s*constructor\b', decl) or (fn and fn.group(1) in fctx.contracts) or \
            re.search(r'\binitiali[sz]e\w*\b|\binitializer\b', decl):
        return 0
    # caller values: params and locals derived from them; NOT msg.value nor locals derived only from it (bounded)
    u = set(params(decl))
    for _ in range(2):
        for mm in re.finditer(r'\b[A-Za-z_]\w*(?:\s+(?:memory|storage))?\s+([a-z_]\w*)\s*=\s*([^;]+);', rest):
            if set(IDS.findall(mm.group(2))) & u:
                u.add(mm.group(1))
    n = 0
    for m in ARITH.finditer(rest):
        if m.group(2):
            a, op, b = m.group(1), m.group(2), m.group(3)
        else:
            a, op, b = m.group(4), m.group(5), m.group(6)
        conds = conditions_before(rest, m.start())
        ctl_a = set(IDS.findall(a or '')) & u
        ctl_b = set(IDS.findall(b or '')) & u
        if op == '-':
            nb = NORM(b)
            # bounded above by anything (a balance, a cap) -> by the supply invariant the subtraction is safe
            upper = any(('>=' + nb) in c or ('>' + nb) in c or (nb + '<=') in c or (nb + '<') in c for c in conds)
            if not ctl_b or upper or protected(op, a, b, conds):
                continue
        else:
            # G71 fix: an operand is bounded only if it stands ALONE on one side of a comparison
            # (x <= CAP, X >= x); appearing inside a condition - e.g. the overflowing product itself in
            # require(this.balance >= amount * sellPrice), or another sum's check - bounds nothing.
            def bounded(v):
                e = re.escape(v)
                return any(re.search(r'(?:^|[(&|!,])' + e + r'(?:<=|<)(?![<=])|(?:>=|>)' + e + r'(?:$|[)&|,])', c)
                           for c in conds)
            free = {v for v in (ctl_a | ctl_b) if not bounded(v)}
            if not free or protected(op, a, b, conds):
                continue
        n += 1
    return n



# ---- G77: polarity-aware conditions, index identifiers, constant functions -----------------------------------
# Read on 22 cve negative-file FPs of v3: (1) 0.4 early-exit checks `if (balanceOf[msg.sender] < _value) throw;`
# protect exactly like require(balanceOf[msg.sender] >= _value) but were not seen; (2) in `balances[_to] += _value`
# the parameter `_to` is only an INDEX - the caller does not control the value of balances[_to]; (3) 0.4 `constant`
# functions write no state. An upper bound must keep its DIRECTION: require(_value > 0) bounds nothing (the
# batchTransfer CVE has exactly that), while `if (_value > cap) throw;` does.
EXIT_IF = re.compile(r'\bif\s*\(')


def conditions_pol(rest, pos):
    """-> [(normalized condition, +1|-1)] before pos. require/assert/while and a plain if hold (+1); an `if` whose
    body is only throw / revert(...) / return holds NEGATED (-1). bool locals and aliases as in v3."""
    out = []
    for m in COND.finditer(rest[:pos]):
        d, i = 1, m.end()
        while i < len(rest) and d:
            d += {'(': 1, ')': -1}.get(rest[i], 0); i += 1
        c = NORM(rest[m.end():i - 1])
        pol = 1
        if rest[m.start():m.start() + 2] == 'if':
            tail = rest[i:i + 60].lstrip()
            if re.match(r'(?:\{\s*)?(?:throw|revert\s*\(|return\b)', tail):
                pol = -1
        out.append((c, pol))
    out += [(NORM(m.group(2)), 1) for m in BOOLDEF.finditer(rest[:pos]) if re.search(r'[<>]=?|==', m.group(2))]
    for m in ALIAS.finditer(rest[:pos]):
        al, orig = NORM(m.group(1)), NORM(m.group(2))
        out += [(re.sub(r'(?<![\w.])' + re.escape(al) + r'(?![\w\[])', orig, c), pl) for c, pl in out if al in c]
    return out


def _side(v):
    return r'(?:^|[(&|!,])' + re.escape(v) + r'(?:$|[)&|,])'


def upper_bounded(v, conds):
    e = re.escape(v)
    hold = [r'(?:^|[(&|!,])' + e + r'(?:<=|<)(?![<=])', r'(?:>=|>)' + e + r'(?:$|[)&|,])']
    neg = [r'(?:^|[(&|!,])' + e + r'(?:>=|>)(?![>=])', r'(?:<=|<)' + e + r'(?:$|[)&|,])']
    for c, pol in conds:
        for rx in (hold if pol > 0 else neg):
            m = re.search(rx, c)
            if not m: continue
            other = c[m.end():] if c[m.start():].lstrip('(&|!,').startswith(NORM(v)) else c[:m.start()]
            if re.fullmatch(r'[(&|!,]*0+[)&|,]*', other.split('&&')[0].split('||')[0] or 'x'):
                continue                                     # a bound by zero bounds nothing
            return True
    return False


def sub_protected(a, b, conds):
    a, b = NORM(a), NORM(b)
    for c, pol in conds:
        if pol > 0 and any(x in c for x in (a + '>=' + b, a + '>' + b, b + '<=' + a, b + '<' + a)): return True
        if pol < 0 and any(x in c for x in (a + '<' + b, a + '<=' + b, b + '>' + a, b + '>=' + a)): return True
    return False


def ctl_ids(expr, u):
    """identifiers of expr that the caller controls - NOT those only used as an index (balances[_to])."""
    return set(IDS.findall(re.sub(r'\[[^\]]*\]', '', expr or ''))) & u


def exploitable_ops_v4(func_text, fctx):
    decl, rest = split_decl(func_text)
    if re.search(r'\b(internal|private|pure|view|constant)\b', decl):
        return 0
    fn = re.search(r'\bfunction\s+(\w+)', decl)
    if re.match(r'\s*constructor\b', decl) or (fn and fn.group(1) in fctx.contracts) or \
            re.search(r'\binitiali[sz]e\w*\b|\binitializer\b', decl):
        return 0
    u = set(params(decl))
    for _ in range(2):
        for mm in re.finditer(r'\b[A-Za-z_]\w*(?:\s+(?:memory|storage))?\s+([a-z_]\w*)\s*=\s*([^;]+);', rest):
            if ctl_ids(mm.group(2), u):
                u.add(mm.group(1))
    n = 0
    for m in ARITH.finditer(rest):
        a, op, b = (m.group(1), m.group(2), m.group(3)) if m.group(2) else (m.group(4), m.group(5), m.group(6))
        conds = conditions_pol(rest, m.start())
        if op == '-':
            cb = ctl_ids(b, u)
            if not cb or upper_bounded(NORM(b), conds) or sub_protected(a, b, conds):
                continue
        elif op == '*':
            # G77: a bound on one factor does not bound a product - `amount * sellPrice` with amount <= balance still
            # overflows when the other factor (an owner-set price) is large; that is the sell() CVE, 27 cve golds.
            # Safe only if the OTHER factor is a constant expression, or the product is checked (c / a == b).
            ca, cb = ctl_ids(a, u), ctl_ids(b, u)
            if not (ca or cb) or protected(op, a, b, [c for c, _ in conds]):
                continue
            other = b if ca and not cb else a if cb and not ca else None
            if other is not None and _constant_expr(other, fctx):
                free = {v for v in (ca | cb) if not upper_bounded(v, conds)}
                if not free:
                    continue
        else:
            free = {v for v in (ctl_ids(a, u) | ctl_ids(b, u)) if not upper_bounded(v, conds)}
            if not free or protected(op, a, b, [c for c, _ in conds]):
                continue
        n += 1
    return n


def _constant_expr(x, fctx):
    x = NORM(x)
    if re.fullmatch(r'\(?\d+(?:e\d+)?\)?(?:ether|finney|szabo|wei|gwei)?', x): return True
    if re.fullmatch(r'\(?\d+\*\*\(?[\w.()]+\)?\)?', x): return True       # 10**decimals
    base = re.split(r'[.\[(]', x)[0]
    return base in getattr(fctx, 'const', set()) or bool(re.fullmatch(r'[A-Z][A-Z0-9_]+', base))
