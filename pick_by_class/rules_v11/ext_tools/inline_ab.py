r"""inline_ab.py - G65. How much of the bottleneck is interprocedural, and at what cost.

For every function row of each benchmark: take its text, INLINE internal callees (a call `name(` not
preceded by `.`, whose name is a function defined in the same file) by splicing the callee's body in at
the call site (depth <= 2, each callee once), then run the module's existing rule on the original and on
the inlined text. A firing that appears only after inlining is an interprocedural hit. Counts per
benchmark at OR level (only rows no other rule of the class already fired), plus a breakdown by WHERE
the evidence came from, so the cost can be explained, not only measured.
"""
import sys, os, re, gzip, json, argparse, importlib, collections
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11/ext_tools')
from ab_rule import BENCH, IO, READABLE, blank
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11')

FN = re.compile(r'\bfunction\s+(\w+)\s*\(')
KW = {'require', 'assert', 'revert', 'if', 'for', 'while', 'return', 'emit', 'new', 'keccak256', 'sha256',
      'abi', 'address', 'payable', 'uint', 'int', 'bytes', 'string', 'bool', 'super', 'this', 'type'}


def functions(text):
    """name -> list of (decl, body_inner) for every function with a body in the file."""
    out = collections.defaultdict(list)
    for m in FN.finditer(text):
        b = text.find('{', m.end()); s = text.find(';', m.end())
        if b == -1 or (s != -1 and s < b): continue
        d, e = 0, None
        for i in range(b, len(text)):
            if text[i] == '{': d += 1
            elif text[i] == '}':
                d -= 1
                if d == 0: e = i; break
        if e: out[m.group(1)].append(text[b + 1:e])
    return out


CALL = re.compile(r'(?<![\w.])([A-Za-z_]\w*)\s*\(')


def inline(body, fns, depth=2, seen=None):
    seen = set() if seen is None else seen
    if depth == 0: return body
    def rep(m):
        n = m.group(1)
        if n in KW or n not in fns or n in seen or len(fns[n]) != 1: return m.group(0)
        seen.add(n)
        inner = inline(fns[n][0], fns, depth - 1, seen)
        return '{ ' + inner.replace('\n', ' ') + ' } ' + m.group(0)   # callee body runs at the call site
    # keep line count: callee text is flattened onto the call line
    head, sep, tail = body.partition('{')
    return head + sep + CALL.sub(rep, tail)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--module', required=True); ap.add_argument('--cls', required=True)
    ap.add_argument('--show', default=None); ap.add_argument('--env', default='')
    a = ap.parse_args()
    for kv in filter(None, a.env.split(',')):
        k, v = kv.split('='); os.environ[k] = v
    mod = importlib.import_module(a.module)
    for b, (tag, root) in BENCH.items():
        c = collections.Counter(); files = {}; shown = 0
        for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt'):
            r = json.loads(l)
            if r.get('excluded'): continue
            p, (s, t) = r['path'], r['span']; g = a.cls in (r.get('gold') or [])
            other = any(f.partition('/')[0] == a.cls for f in r['fired'])
            if p not in files:
                try:
                    txt = blank(open(root + p, encoding='utf-8', errors='replace').read())
                except OSError:
                    files[p] = None; continue
                files[p] = (txt.split('\n'), functions(txt))
            if not files[p]: continue
            L, fns = files[p]
            body = '\n'.join(L[s - 1:t])
            c['pos'] += g
            if other: continue
            base = bool(mod.fires_kept(body))
            if base: continue
            if bool(mod.fires_kept(inline(body, fns))):
                c['+TP' if g else '+FP'] += 1
                if a.show == b and b in READABLE and shown < 30:
                    shown += 1; print('   %s %s:%d %s' % ('TP' if g else 'FP', p.split('/')[-1][:34], s, ' '.join(L[s - 1].split())[:80]))
        print('%-9s pos %4d | inline-only at OR level: +TP %d +FP %d' % (b, c['pos'], c['+TP'], c['+FP']))


if __name__ == '__main__':
    main()
