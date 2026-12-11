r"""ab_rule.py - function-level A/B of one rule change, on all four benchmarks, counts only.

For every function row of each benchmark (same rows and gold as ext_lf_spec), re-extract the function
text from the source, blank comments, run <module>.fires_kept(body) with the flag off and on, and
count, for the class: TP/FP added and removed, and the resulting OR-level change when combined with
every other rule that already fired that class in the row (so a new hit on an already-fired function
counts as nothing). Numbers-only benchmarks print counts and never source.

  python3 -I ab_rule.py --module ree_v11 --flag RULES_REE_CAST --cls Reentrancy [--show dappscan]
"""
import sys, os, re, gzip, json, argparse, importlib, collections
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11')
sys.path.insert(0, '/home/user/Vuln-solidity')
IO = '/tmp/claude-0/s/831440846204/scratchpad/io'
BENCH = {'dappscan': ('v22_dappscan', '/home/user/inpluslab/dappscan/'),
         'salzano': ('v22_salzano', '/home/user/fsalzano/salzano/'),
         'smartbugs': ('v22_smartbugs', '/home/user/smartbugs/smartbugs-curated/'),
         'cve': ('cve_tag', '/home/user/')}
READABLE = {'dappscan', 'cve'}
_CMT = re.compile(r'//[^\n]*|/\*.*?\*/', re.S)


def blank(src):
    return _CMT.sub(lambda m: re.sub(r'[^\n]', ' ', m.group(0)), src)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--module', required=True); ap.add_argument('--flag', required=True)
    ap.add_argument('--cls', required=True); ap.add_argument('--show', default=None)
    ap.add_argument('--only', default=None, help='comma list of benchmarks')
    a = ap.parse_args()
    mod = importlib.import_module(a.module)
    for b, (tag, root) in BENCH.items():
        if a.only and b not in a.only.split(','): continue
        cnt = collections.Counter(); src = {}; shown = 0
        for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt'):
            r = json.loads(l)
            if r.get('excluded'): continue
            p, (s, t) = r['path'], r['span']
            g = a.cls in (r.get('gold') or [])
            other = any(f.partition('/')[0] == a.cls for f in r['fired'])
            try:
                L = src.setdefault(p, blank(open(root + p, encoding='utf-8', errors='replace').read()).split('\n'))
            except OSError:
                continue
            body = '\n'.join(L[s - 1:t])
            os.environ[a.flag] = '0'; off = bool(mod.fires_kept(body))
            os.environ[a.flag] = '1'; on = bool(mod.fires_kept(body))
            cnt['pos'] += g
            if on != off:
                cnt[('rule +' if on else 'rule -') + ('TP' if g else 'FP')] += 1
                if not other:
                    cnt[('OR +' if on else 'OR -') + ('TP' if g else 'FP')] += 1
                    if a.show == b and b in READABLE and on and shown < 25:
                        shown += 1
                        print('   %s %s:%d %s' % ('TP' if g else 'FP', p.split('/')[-1][:40], s, ' '.join(L[s - 1].split())[:90]))
        print('%-9s pos %4d | rule +TP %d +FP %d -TP %d -FP %d | OR-level +TP %d +FP %d -TP %d -FP %d' % (
            b, cnt['pos'], cnt['rule +TP'], cnt['rule +FP'], cnt['rule -TP'], cnt['rule -FP'],
            cnt['OR +TP'], cnt['OR +FP'], cnt['OR -TP'], cnt['OR -FP']))


if __name__ == '__main__':
    main()
