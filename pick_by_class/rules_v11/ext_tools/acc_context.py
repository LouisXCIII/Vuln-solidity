r"""acc_context.py - G68. AccessControl context: an unguarded public function that writes a state variable
the code itself treats as privileged.

A state variable is PRIVILEGED if at least one OTHER function that writes it is guarded (access-check
modifier, require(msg.sender == ...), hasRole, ...) or it is written in the constructor and by a guarded
function. The developers' own guards define the policy; an external/public, unguarded function writing the
same variable contradicts it. Measured per benchmark against the class gold, alone and combined with the
existing AccessControl rules. Counts only.
"""
import sys, re, gzip, json, collections
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11/ext_tools')
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11')
from ab_rule import BENCH, IO, blank
from provenance import FileCtx
from acc_v11 import split_decl
from consensus_tier import wil


def writes(body, own_slot_ok=False):
    out = set()
    for m in re.finditer(r'(?<![\w.])([A-Za-z_]\w*)\s*((?:\[[^\]\n]{0,120}\]\s*|\.\s*[A-Za-z_]\w*\s*)*)(?:=(?!=)|\+=|-=|\.push\s*\(|\.pop\s*\()', body):
        # G68: writing the CALLER'S OWN slot (x[msg.sender] = ...) is not a privileged write
        if own_slot_ok and re.match(r'\s*\[\s*(?:msg\s*\.\s*sender|_msgSender\(\))\s*\]', m.group(2) or ''):
            continue
        out.add(m.group(1))
    return out


def state_vars(text):
    """names declared at contract level (outside function bodies), very roughly."""
    depth = 0; buf = []; out = set()
    for ch in text:
        if ch == '{': depth += 1; buf.append(ch if depth <= 1 else '')
        elif ch == '}': depth -= 1
        elif depth <= 1: buf.append(ch)
    top = ''.join(buf)
    for m in re.finditer(r'(?:^|[;{])\s*(?:mapping\s*\(.*?\)|[A-Za-z_]\w*(?:\[\d*\])*)\s+(?:(?:public|private|internal|constant|immutable|payable)\s+)*([A-Za-z_]\w*)(?=\s*(?:=|;))', top, re.M):
        out.add(m.group(1))
    return out


def privileged_unguarded(func_text, fctx, svars):
    decl, rest = split_decl(func_text)
    if not re.search(r'\b(public|external)\b', decl) or re.search(r'\b(view|pure)\b', decl): return False
    if re.match(r'\s*(constructor|modifier)\b', decl) or re.search(r'\binitiali[sz]e', decl): return False
    fn = re.search(r'\bfunction\s+(\w+)', decl)
    if fn and fn.group(1) in fctx.contracts: return False   # 0.4 named constructor
    me = [(d, b, g) for d, b, g in fctx.funcs if d.strip() == decl.strip()]
    if me and me[0][2]: return False                       # this function is itself guarded
    for v in writes(rest, own_slot_ok=True) & svars:
        others = [(d, b, g) for d, b, g in fctx.funcs if d.strip() != decl.strip() and v in writes(b)
                  and not re.search(r'\b(internal|private)\b', d)]
        # G68 v2: the variable is privileged only if EVERY other writer is guarded or the constructor -
        # the candidate is the single unguarded writer. (v1 - one guarded writer suffices - flagged
        # transfer() because mint() is onlyOwner: the guard protects the ACTION, not the variable.)
        if others and all(g for d, b, g in others):
            return True
    return False


def main():
    for b, (tag, root) in BENCH.items():
        c = collections.Counter(); files = {}; pos = 0
        for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt'):
            r = json.loads(l)
            if r.get('excluded'): continue
            g = 'AccessControl' in (r.get('gold') or []); pos += g
            p, (s, t) = r['path'], r['span']
            if p not in files:
                try:
                    txt = blank(open(root + p, encoding='utf-8', errors='replace').read())
                    files[p] = (txt.split('\n'), FileCtx(txt), state_vars(txt))
                except OSError: files[p] = None
            if not files[p]: continue
            L, fc, sv = files[p]
            pu = privileged_unguarded('\n'.join(L[s - 1:t]), fc, sv)
            rule = any(f.startswith('AccessControl/') for f in r['fired'])
            for k, h in (('rules OR', rule), ('PRIV_UNGUARDED alone', pu), ('rules AND PRIV_UNGUARDED', rule and pu)):
                if h: c[(k, g)] += 1
        print('%-9s pos %3d' % (b, pos))
        for k in ('rules OR', 'PRIV_UNGUARDED alone', 'rules AND PRIV_UNGUARDED'):
            tp, n = c[(k, True)], c[(k, True)] + c[(k, False)]
            print('   %-26s P%.3f lcb%.3f R%.2f n%d' % (k, tp / max(1, n), wil(tp, n), tp / max(1, pos), n))


if __name__ == '__main__':
    main()
