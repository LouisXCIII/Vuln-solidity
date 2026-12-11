r"""acc_funds_context.py - G69. AccessControl: give ACC_V11_PRIV_FUNDS the two halves of the class's own
definition it does not check ("tra tien cho nguoi ngoai ma ham khong co kiem tra quyen").

PRIV_FUNDS fires on any reachable function that moves the contract's holdings out - guarded or not, to
anyone. Gates, measured cumulatively on its firings:
  G1 unguarded   no access-check modifier / require(msg.sender == ...) / hasRole / onlyX(...) in the function
  G2 to outsider the recipient of an outflow is USER-chosen (msg.sender, a parameter, ...): money can be
                 pulled to whoever calls; funds sent to owner/treasury (ADMIN) are harmless to trigger
  G3 no own debit the function does not debit or check the caller's own ledger slot (x[msg.sender] -= / = 0 /
                 require(x[msg.sender] ...)): with it, it is a user withdrawing their own funds
"""
import sys, re, gzip, json, collections
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11/ext_tools')
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11')
from ab_rule import BENCH, IO, blank
from provenance import FileCtx, recv_class, params
from acc_v11 import split_decl, GUARD_MOD
from consensus_tier import wil

SENDER = r'(?:msg\s*\.\s*sender|_msgSender\s*\(\s*\))'
GUARD_BODY = re.compile(r'require\s*\(\s*' + SENDER + r'\s*==|require\s*\(\s*[\w.\[\]()]+\s*==\s*' + SENDER +
                        r'|if\s*\(\s*' + SENDER + r'\s*!=|if\s*\(\s*[\w.]+\s*!=\s*' + SENDER + r'|hasRole\s*\(|_checkOwner|'
                        r'\bonly\w*\s*\(\s*\)|isOwner\s*\(|require\s*\(\s*\w*(?:auth|admin|owner|operator)\w*\s*\[\s*' + SENDER, re.I)
OWN_DEBIT = re.compile(r'\b\w+\s*\[\s*' + SENDER + r'\s*\](?:\s*\[[^\]]*\]|\s*\.\s*\w+)*\s*(?:-=|=(?!=))|'
                       r'require\s*\([^;]*\b\w+\s*\[\s*' + SENDER + r'\s*\]|'
                       r'\b\w+\s*\[\s*(\w+)\s*\](?:\s*\.\s*\w+)*\s*(?:-=)')
# outflow recipients: ERC20 transfer(to, amt) / safeTransfer(to, amt) / transferFrom(from, to, amt) /
# ETH x.transfer(amt) x.send(amt) x.sendValue(amt) x.call{value:}()
ERC2 = re.compile(r'\.\s*(?:transfer|safeTransfer|uniTransfer)\s*\(\s*([^,;()]+(?:\([^()]*\))?[^,;()]*)\s*,')
ERC3 = re.compile(r'\.\s*(?:transferFrom|safeTransferFrom)\s*\(\s*[^,;]+,\s*([^,;()]+(?:\([^()]*\))?[^,;()]*)\s*,')
ETH = re.compile(r'((?:payable|address)\s*\([^()]*\)|[A-Za-z_][\w.\[\]]*)\s*\.\s*(?:transfer|send|sendValue)\s*\(\s*[^,;()]*(?:\([^()]*\))?[^,;()]*\)'
                 r'|((?:payable|address)\s*\([^()]*\)|[A-Za-z_][\w.\[\]]*)\s*\.\s*call\s*(?:\{[^}]*value|\.\s*value)')


def recipients(rest):
    out = [m.group(1) for m in ERC2.finditer(rest)] + [m.group(1) for m in ERC3.finditer(rest)]
    out += [m.group(1) or m.group(2) for m in ETH.finditer(rest)]
    return [r for r in out if r and 'address(this)' not in r.replace(' ', '')]


def gates(func_text, fctx):
    decl, rest = split_decl(func_text)
    me = [g for d, b, g in fctx.funcs if d.strip() == decl.strip()]
    fn = re.search(r'\bfunction\s+(\w+)', decl)
    g1 = not (GUARD_MOD.search(decl) or GUARD_BODY.search(rest) or (me and me[0]) or (fn and fn.group(1) in fctx.contracts))
    ps = params(decl)
    locals_ = {m.group(1): m.group(2) for m in re.finditer(
        r'\b[A-Za-z_]\w*(?:\s+(?:payable|memory|storage))?\s+([a-z_]\w*)\s*=\s*([^;]+);', rest)}
    g2 = any(recv_class(r, ps, locals_, fctx) == 'USER' for r in recipients(rest))
    g3 = not OWN_DEBIT.search(rest)
    return g1, g2, g3


def main():
    for b, (tag, root) in BENCH.items():
        c = collections.Counter(); files = {}; pos = 0
        for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt'):
            r = json.loads(l)
            if r.get('excluded'): continue
            g = 'AccessControl' in (r.get('gold') or []); pos += g
            ids = {f.partition('/')[2].split('@')[0] for f in r['fired'] if f.startswith('AccessControl/')}
            if not ids: continue
            c[('OR', g)] += 1
            if 'ACC_V11_PRIV_FUNDS' not in ids: c[('OR without PRIV_FUNDS', g)] += 1
            p, (s, t) = r['path'], r['span']
            if p not in files:
                try: txt = blank(open(root + p, encoding='utf-8', errors='replace').read()); files[p] = (txt.split('\n'), FileCtx(txt))
                except OSError: files[p] = None
            if not files[p] or 'ACC_V11_PRIV_FUNDS' not in ids: continue
            L, fc = files[p]
            g1, g2, g3 = gates('\n'.join(L[s - 1:t]), fc)
            c[('PRIV_FUNDS', g)] += 1
            if g1: c[('+G1 unguarded', g)] += 1
            if g1 and g2: c[('+G2 to outsider', g)] += 1
            if g1 and g2 and g3: c[('+G3 no own debit', g)] += 1
        print('%-9s pos %3d' % (b, pos))
        for k in ('OR', 'OR without PRIV_FUNDS', 'PRIV_FUNDS', '+G1 unguarded', '+G2 to outsider', '+G3 no own debit'):
            tp, n = c[(k, True)], c[(k, True)] + c[(k, False)]
            print('   %-22s P%.3f lcb%.3f R%.2f n%d' % (k, tp / max(1, n), wil(tp, n), tp / max(1, pos), n))


if __name__ == '__main__':
    main()
