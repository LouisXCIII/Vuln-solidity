r"""recall_gap.py - gold functions an external tool's declared detector catches and the project's rules miss.
Per benchmark, per class: gold n, rules hit, tool hit, tool-only (rules miss), and which detectors.
Counts only for numbers-only benchmarks; --show prints DAppSCAN/cve cases (readable) for root-causing.
"""
import sys, collections, argparse
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11/ext_tools')
from consensus_tier import load, STRONG, POOL, CL

IO = '/tmp/claude-0/s/831440846204/scratchpad/io'
BENCH = {
    'dappscan': ('v22_dappscan', {'slither': 'sl_dappscan/slither_lf'}),
    'salzano': ('v22_salzano', {'slither': 'sl_salzano/slither_lf', 'aderyn': 'ad_salzano/aderyn_lf'}),
    'smartbugs': ('v22_smartbugs', {'slither': 'sl_smartbugs/slither_lf', 'aderyn': 'ad_smartbugs/aderyn_lf',
                                    'mythril': 'my_smartbugs/mythril_lf'}),
    'cve': ('cve_tag', {'slither': 'sl_cve/slither_lf'}),
}


def rows(b):
    tag, tools = BENCH[b]
    R = load('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag))
    T = {n: load('%s/%s.jsonl.gz' % (IO, p)) for n, p in tools.items()}
    for k, (g, f, _) in R.items():
        yield k, g, f, {n: t[k][1] for n, t in T.items() if k in t and t[k][2]}


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--show', default=None, help='bench:class'); a = ap.parse_args()
    if a.show:
        b, c = a.show.split(':')
        for k, g, f, tf in rows(b):
            if c not in g or any(x.partition('/')[0] in POOL.get(c, {c}) for x in f): continue
            dets = sorted({x.partition('/')[2] for n, fs in tf.items() for x in fs
                           if x.partition('/')[0] in POOL.get(c, {c}) and x.partition('/')[2] in STRONG[n].get(c, set())})
            if dets: print('%s:%d-%d %s' % (k[0], k[1][0], k[1][1], dets))
        return
    for b in BENCH:
        print('== %s' % b)
        for c in CL:
            n = rh = th = only = 0; det = collections.Counter()
            for k, g, f, tf in rows(b):
                if c not in g or not tf: continue
                n += 1
                r = any(x.partition('/')[0] in POOL.get(c, {c}) for x in f)
                ds = {x.partition('/')[2] for nm, fs in tf.items() for x in fs
                      if x.partition('/')[0] in POOL.get(c, {c}) and x.partition('/')[2] in STRONG[nm].get(c, set())}
                rh += r; th += bool(ds)
                if ds and not r:
                    only += 1; det.update(ds)
            if n: print('  %-13s gold %4d  rules %4d  tools %4d  tool-only %3d  %s' % (c, n, rh, th, only, det.most_common(3)))


if __name__ == '__main__':
    main()
