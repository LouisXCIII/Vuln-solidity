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
