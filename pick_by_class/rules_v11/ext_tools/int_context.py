r"""int_context.py - G71. IntegerOU context: does the CALLER control an operand of the raw arithmetic?

Fixed before measuring. On the functions where an IntegerOU rule fires:
  C1 operand control  a raw + - * (or += -= *=), not via SafeMath, has an operand that is a parameter,
                      msg.value, or a local assigned from one (one hop). Arithmetic on constants, state or
                      admin values cannot be pushed past the bound by the caller.
  C2 not constructor  constructor / 0.4 named constructor / initializer: the deployer picks the arguments.
  C3 no overflow check in the function: require/assert(a + b >= a | c / a == b | a - b <= a | x <= MAX ...)
Counts only for numbers-only benchmarks.
"""
import sys, re, gzip, json, collections
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11/ext_tools')
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11')
from ab_rule import BENCH, IO, blank
from ctx_provenance import FileCtx, params
from acc_v11 import split_decl
from consensus_tier import wil

OPERAND = r'[A-Za-z_][\w.]*(?:\[[^\]\n]{0,60}\])*(?:\([^()\n]{0,60}\))?'
ARITH = re.compile(r'(' + OPERAND + r')\s*([+\-*])\s*(?![=+\-])(' + OPERAND + r')|(' + OPERAND + r')\s*([+\-*])=\s*([^;]+)')
CHECK = re.compile(r'\b(?:require|assert)\s*\([^;]*(?:\+[^;]*>=|>=[^;]*\+|/[^;]*==|==[^;]*/|-[^;]*<=|<=[^;]*-|'
                   r'<=\s*(?:MAX|max|type\s*\(\s*uint)|>\s*0\s*&&)')
IDS = re.compile(r'(?<![\w.])([A-Za-z_]\w*)')


def user_vars(decl, rest):
    u = set(params(decl)) | {'msg.value'}
    for _ in range(2):                                     # locals assigned from a user value, one or two hops
        for m in re.finditer(r'\b[A-Za-z_]\w*(?:\s+(?:memory|storage))?\s+([a-z_]\w*)\s*=\s*([^;]+);', rest):
            if set(IDS.findall(m.group(2))) & u or 'msg.value' in m.group(2):
                u.add(m.group(1))
    return u


def gates(func_text, fctx):
    decl, rest = split_decl(func_text)
    fn = re.search(r'\bfunction\s+(\w+)', decl)
    ctor = bool(re.match(r'\s*constructor\b', decl) or (fn and fn.group(1) in fctx.contracts) or
                re.search(r'\binitiali[sz]e\w*\b|\binitializer\b', decl))
    u = user_vars(decl, rest)
    c1 = False
    for m in ARITH.finditer(rest):
        ops = ' '.join(x for x in m.groups() if x and x not in '+-*')
        if 'msg.value' in ops or set(IDS.findall(ops)) & u:
            c1 = True; break
    return c1, not ctor, not CHECK.search(rest)


def main():
    for b, (tag, root) in BENCH.items():
        c = collections.Counter(); files = {}; pos = 0
        for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt'):
            r = json.loads(l)
            if r.get('excluded'): continue
            g = 'IntegerOU' in (r.get('gold') or []); pos += g
            if not any(f.startswith('IntegerOU/') for f in r['fired']): continue
            p, (s, t) = r['path'], r['span']
            if p not in files:
                try: txt = blank(open(root + p, encoding='utf-8', errors='replace').read()); files[p] = (txt.split('\n'), FileCtx(txt))
                except OSError: files[p] = None
            if not files[p]: continue
            L, fc = files[p]
            c1, c2, c3 = gates('\n'.join(L[s - 1:t]), fc)
            c[('OR', g)] += 1
            if c1: c[('+C1 caller operand', g)] += 1
            if c1 and c2: c[('+C2 not constructor', g)] += 1
            if c1 and c2 and c3: c[('+C3 no overflow check', g)] += 1
            if not c1: c[('rejected by C1', g)] += 1
        print('%-9s pos %4d' % (b, pos))
        for k in ('OR', '+C1 caller operand', '+C2 not constructor', '+C3 no overflow check', 'rejected by C1'):
            tp, n = c[(k, True)], c[(k, True)] + c[(k, False)]
            print('   %-24s P%.3f lcb%.3f R%.3f n%d' % (k, tp / max(1, n), wil(tp, n), tp / max(1, pos), n))


if __name__ == '__main__':
    main()


# ---- G71 v2: per-operation protection -----------------------------------------------------------------------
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


def exploitable_ops(func_text, fctx):
    """-> number of raw ops with a caller-controlled operand and no dominating protection (0 if constructor)."""
    decl, rest = split_decl(func_text)
    fn = re.search(r'\bfunction\s+(\w+)', decl)
    if re.match(r'\s*constructor\b', decl) or (fn and fn.group(1) in fctx.contracts) or \
            re.search(r'\binitiali[sz]e\w*\b|\binitializer\b', decl):
        return 0
    u = user_vars(decl, rest)
    n = 0
    for m in ARITH.finditer(rest):
        if m.group(2):
            a, op, b = m.group(1), m.group(2), m.group(3)
        else:
            a, op, b = m.group(4), m.group(5), m.group(6)
        ops = (a or '') + ' ' + (b or '')
        if not ('msg.value' in ops or set(IDS.findall(ops)) & u):
            continue
        # a call result after a SafeMath-like name is not raw arithmetic (x.add(y) never matches ARITH anyway)
        if protected(op, a, b, conditions_before(rest, m.start())):
            continue
        n += 1
    return n


def main2():
    for b, (tag, root) in BENCH.items():
        c = collections.Counter(); files = {}; pos = 0
        for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt'):
            r = json.loads(l)
            if r.get('excluded'): continue
            g = 'IntegerOU' in (r.get('gold') or []); pos += g
            if not any(f.startswith('IntegerOU/') for f in r['fired']): continue
            p, (s, t) = r['path'], r['span']
            if p not in files:
                try: txt = blank(open(root + p, encoding='utf-8', errors='replace').read()); files[p] = (txt.split('\n'), FileCtx(txt))
                except OSError: files[p] = None
            if not files[p]: continue
            L, fc = files[p]; body = '\n'.join(L[s - 1:t])
            c1 = gates(body, fc)[0]
            c[('OR', g)] += 1
            if c1: c[('C1 caller operand', g)] += 1
            if exploitable_ops(body, fc): c[('C1 + unprotected op', g)] += 1
        print('%-9s pos %4d' % (b, pos))
        for k in ('OR', 'C1 caller operand', 'C1 + unprotected op'):
            tp, n = c[(k, True)], c[(k, True)] + c[(k, False)]
            print('   %-22s P%.3f lcb%.3f R%.3f n%d' % (k, tp / max(1, n), wil(tp, n), tp / max(1, pos), n))


if __name__ == '__main__' and len(sys.argv) > 1 and sys.argv[1] == 'v2':
    main2()


# ---- G71 v3: who really controls the operand, and can it reach the bound -------------------------------------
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


def main3():
    for b, (tag, root) in BENCH.items():
        c = collections.Counter(); files = {}; pos = 0
        for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt'):
            r = json.loads(l)
            if r.get('excluded'): continue
            g = 'IntegerOU' in (r.get('gold') or []); pos += g
            if not any(f.startswith('IntegerOU/') for f in r['fired']): continue
            p, (s, t) = r['path'], r['span']
            if p not in files:
                try: txt = blank(open(root + p, encoding='utf-8', errors='replace').read()); files[p] = (txt.split('\n'), FileCtx(txt))
                except OSError: files[p] = None
            if not files[p]: continue
            L, fc = files[p]; body = '\n'.join(L[s - 1:t])
            c[('OR', g)] += 1
            if exploitable_ops(body, fc): c[('v2 unprotected op', g)] += 1
            if exploitable_ops_v3(body, fc): c[('v3 reachable+unbounded', g)] += 1
        print('%-9s pos %4d' % (b, pos))
        for k in ('OR', 'v2 unprotected op', 'v3 reachable+unbounded'):
            tp, n = c[(k, True)], c[(k, True)] + c[(k, False)]
            print('   %-24s P%.3f lcb%.3f R%.3f n%d' % (k, tp / max(1, n), wil(tp, n), tp / max(1, pos), n))


def main4():
    """v3 plus the access-check gate, measured (not applied): does an onlyOwner overflow count?"""
    sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11')
    from ctx_provenance import access_checked
    for b, (tag, root) in BENCH.items():
        c = collections.Counter(); files = {}; pos = 0
        for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt'):
            r = json.loads(l)
            if r.get('excluded'): continue
            g = 'IntegerOU' in (r.get('gold') or []); pos += g
            if not any(f.startswith('IntegerOU/') for f in r['fired']): continue
            p, (s0, t0) = r['path'], r['span']
            if p not in files:
                try: txt = blank(open(root + p, encoding='utf-8', errors='replace').read()); files[p] = (txt.split('\n'), FileCtx(txt))
                except OSError: files[p] = None
            if not files[p]: continue
            L, fc = files[p]; body = '\n'.join(L[s0 - 1:t0])
            c[('OR', g)] += 1
            if exploitable_ops_v3(body, fc):
                c[('v3', g)] += 1
                c[('v3 unguarded' if not access_checked(body, fc) else 'v3 guarded only', g)] += 1
        print('%-9s pos %4d' % (b, pos))
        for k in ('OR', 'v3', 'v3 unguarded', 'v3 guarded only'):
            tp, n = c[(k, True)], c[(k, True)] + c[(k, False)]
            print('   %-18s P%.3f lcb%.3f R%.3f n%d' % (k, tp / max(1, n), wil(tp, n), tp / max(1, pos), n))


# The production definition (label_emit) lives in rules_v11/ctx_integer.py; the measurement uses it, so the
# numbers in G71 are the shipped behaviour.
from ctx_integer import exploitable_ops_v3, conditions_before, protected   # noqa: E402,F811
