r"""dos_context.py - G74. DoS context, straight from the project's definition (PLAN_DATASET):
"lenh tra tien, neu that bai thi revert ca giao dich, gui toi dia chi nguoi ngoai dieu khien duoc. Khong tinh
msg.sender, owner/vi/treasury hay tham so."

Fixed before measuring. A function is a DoS candidate if it contains a payment that REVERTS ON FAILURE -
x.transfer(v) (ETH, one argument), require(x.send(v)) / require(x.call{value:..}()) / if(!x.send(v)) throw|revert,
or an ERC20/721 transfer to x inside require / with safeTransfer - whose recipient x is a STATE address that an
unguarded function writes (an outsider can install a reverting contract there: the King-of-the-Ether shape),
or an element of a storage array/mapping iterated in a loop (one bad entry blocks everyone).
Excluded by the definition: msg.sender, parameters, admin-only state (owner / wallet / treasury).
"""
import sys, re, gzip, json, collections
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11/ext_tools')
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11')
from ab_rule import BENCH, IO, blank
from ctx_provenance import FileCtx, params
from acc_v11 import split_decl
from consensus_tier import wil, POOL

RECV = r'((?:payable|address)\s*\([^()]*\)|[A-Za-z_][\w.]*(?:\[[^\]\n]{0,60}\])*(?:\.\s*\w+)*)'
PAY_REVERT = [
    re.compile(RECV + r'\s*\.\s*transfer\s*\(\s*[^,;()]*(?:\([^()]*\))?[^,;()]*\)'),                     # ETH transfer
    re.compile(r'(?:require|assert)\s*\(\s*' + RECV + r'\s*\.\s*send\s*\('),
    re.compile(r'if\s*\(\s*!\s*' + RECV + r'\s*\.\s*send\s*\('),
    re.compile(r'(?:require|assert)\s*\(\s*' + RECV + r'\s*\.\s*call\s*(?:\{[^}]*value|\.\s*value)'),
]
LOOP = re.compile(r'\bfor\s*\(|\bwhile\s*\(')


def strip_cast(x):
    x = re.sub(r'\s+', '', x)
    m = re.match(r'^(?:payable|address)\((.*)\)$', x)
    return m.group(1) if m else x


def dos_candidate(func_text, fctx):
    decl, rest = split_decl(func_text)
    ps = params(decl)
    in_loop = bool(LOOP.search(rest))
    for rx in PAY_REVERT:
        for m in rx.finditer(rest):
            x = strip_cast(m.group(1))
            if re.match(r'^(?:msg\.sender|_msgSender\(\)|tx\.origin|this)$', x): continue
            base = re.split(r'[.\[(]', x)[0]
            if not base or base in ps: continue
            if '[' in x and in_loop: return 'loop-element'
            if fctx.written_by_user(base): return 'user-installed'
    return None


def main():
    for b, (tag, root) in BENCH.items():
        c = collections.Counter(); files = {}; pos = 0
        for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt'):
            r = json.loads(l)
            if r.get('excluded'): continue
            g = 'DoS' in (r.get('gold') or []); pos += g
            p, (s, t) = r['path'], r['span']
            rule = any(f.partition('/')[0] in POOL['DoS'] for f in r['fired'])
            if p not in files:
                try: txt = blank(open(root + p, encoding='utf-8', errors='replace').read()); files[p] = (txt.split('\n'), FileCtx(txt))
                except OSError: files[p] = None
            if not files[p]: continue
            L, fc = files[p]
            k = dos_candidate('\n'.join(L[s - 1:t]), fc)
            if rule: c[('rules OR', g)] += 1
            if k: c[('DOS_CTX ' + k, g)] += 1; c[('DOS_CTX any', g)] += 1
            if k and rule: c[('rules AND DOS_CTX', g)] += 1
        print('%-9s pos %3d' % (b, pos))
        for k in ('rules OR', 'DOS_CTX user-installed', 'DOS_CTX loop-element', 'DOS_CTX any', 'rules AND DOS_CTX'):
            tp, n = c[(k, True)], c[(k, True)] + c[(k, False)]
            print('   %-24s P%.3f lcb%.3f R%.3f n%d' % (k, tp / max(1, n), wil(tp, n), tp / max(1, pos), n))


if __name__ == '__main__':
    main()
