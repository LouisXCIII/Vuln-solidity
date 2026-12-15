"""run_measure.py - run the production pipeline (ext_measure.job: analyzer + rules, env_prod.sh flags) on every victim file
of dfhl_mech_v2 that holds an exploited entry function, then score reach per mechanism.

  python3 -I run_measure.py run  OUT.jsonl      # analyse (resumable); set ANCHOR_ORIGIN_ROOT=/home/user/dfhl_sources_sfy/
  python3 -I run_measure.py score OUT.jsonl     # per mechanism: incidents whose exploited functions carry an ANCHOR of the
                                                # mechanism's class, and a LABEL of it (label_emit), out of n
A different flag set (e.g. RULES_ACC_INTERPROC=0) run into another OUT file gives the A/B on the same incidents.
"""
import collections, json, os, sys
ROOT = '/home/user/Vuln-solidity'
sys.path.insert(0, ROOT); sys.path.insert(0, ROOT + '/pick_by_class/rules_v11')
SRC = '/home/user/dfhl_sources_sfy/'
BENCH = json.load(open(os.environ.get('DFHL_BENCH', os.path.dirname(os.path.abspath(__file__)) + '/dfhl_mech_v2.json')))


def run(outf):
    import ext_measure as X
    X._init(ROOT, clean=False)
    done = {json.loads(l)['path'] for l in open(outf)} if os.path.exists(outf) else set()
    files = sorted({s['path'] for inc in BENCH for s in inc['spans']} - done)
    with open(outf, 'a') as out:
        for i, p in enumerate(files):
            o = X.job((p, open(SRC + p, encoding='utf-8', errors='surrogateescape').read()))
            out.write(json.dumps(dict(path=p, fail=o.get('fail'), findings=o.get('findings', []))) + '\n'); out.flush()
            if (i + 1) % 25 == 0:
                print(i + 1, len(files), flush=True)


def score(outf):
    import label_emit as LE
    from ctx_provenance import FileCtx
    from label_unified_v9 import blank_comments_keep_bytes as B
    F = {}
    for l in open(outf):
        o = json.loads(l); F[o['path']] = o
    files = {}
    n, anc, lab, failed = collections.Counter(), collections.Counter(), collections.Counter(), collections.Counter()
    other = collections.defaultdict(collections.Counter)
    for inc in BENCH:
        c = inc['cl10']
        if not inc['spans'] or not all(s['path'] in F for s in inc['spans']):
            continue
        n[c] += 1
        if all(F[s['path']]['fail'] for s in inc['spans']):
            failed[c] += 1
        a_hit = l_hit = False
        for s in inc['spans']:
            lo, hi = s['span']
            fired = sorted({'%s/%s' % (f['cls'], f['pid']) for f in F[s['path']]['findings']
                            if f.get('cls') and f.get('pid') and lo <= f['line'] <= hi})
            if s['path'] not in files:
                t = B(open(SRC + s['path'], encoding='utf-8', errors='replace').read()); files[s['path']] = (t.split('\n'), FileCtx(t))
            L, fc = files[s['path']]
            labs = LE.label_one(fired, '\n'.join(L[lo - 1:hi]), fc)
            a_hit |= any(x.split('/')[0] == c for x in fired)
            l_hit |= c in labs
            for x in {x.split('/')[0] for x in fired} - {c}:
                other[c][x] += 1
        anc[c] += a_hit; lab[c] += l_hit
    # G89: the maintainers' own type text for a mechanism CL10's map does not name (sandwich / slippage / front-run)
    import re as _re
    tod = [inc for inc in BENCH if _re.search(r'slippage|sandwich|front.?run|\bmev\b', inc['type']) and all(s['path'] in F for s in inc['spans'])]
    th = sum(any(f.get('cls') == 'TOD' and s['span'][0] <= f['line'] <= s['span'][1] for s in inc['spans'] for f in F[s['path']]['findings']) for inc in tod)
    dh = sum(any((f.get('pid') or '') == 'DF_SANDWICHABLE_SWAP' and s['span'][0] <= f['line'] <= s['span'][1] for s in inc['spans'] for f in F[s['path']]['findings']) for inc in tod)
    print('type slippage/sandwich/front-run: %d incidents, TOD anchor on the exploited function %d (DF_SANDWICHABLE_SWAP %d)' % (len(tod), th, dh))
    allsw = sum(1 for inc in BENCH if all(s['path'] in F for s in inc['spans']) and any((f.get('pid') or '') == 'DF_SANDWICHABLE_SWAP' and s['span'][0] <= f['line'] <= s['span'][1] for s in inc['spans'] for f in F[s['path']]['findings']))
    print('DF_SANDWICHABLE_SWAP on exploited functions of any incident: %d' % allsw)
    print('%-14s %4s %14s %14s %8s  %s' % ('mechanism', 'n', 'anchor reach', 'label reach', 'no AST', 'other classes on the exploited functions'))
    for c in sorted(n, key=lambda k: -n[k]):
        print('%-14s %4d %8d (%.2f) %8d (%.2f) %8d  %s' % (c, n[c], anc[c], anc[c] / n[c], lab[c], lab[c] / n[c], failed[c],
                                                          dict(other[c].most_common(5))))


if __name__ == '__main__':
    {'run': run, 'score': score}[sys.argv[1]](sys.argv[2])
