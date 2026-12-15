"""df_label_policy.py - G87. Should the data-flow pids (G83-G86) reach the LABEL layer, and how?
  CURRENT  ANCHOR_ONLY (G85): DF never votes
  VOTE     a DF pid counts as one mechanism family: it labels only together with another rule of the class
  SOLO     a DF pid alone makes a tier-B label (like MECHANISM_SOLO_V2)
Primary benchmarks: ext_lf_spec `fired` + the DF pids measured per function by anchor_interproc_measure (g85_rows_*).
Real exploits: dfhl_mech_v2 production findings (v2_on.jsonl)."""
import collections, gzip, json, sys
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11'); sys.path.insert(0, '/home/user/Vuln-solidity')
import label_emit as LE
from acc_interproc_anchor import vuln_type
from ctx_provenance import FileCtx
from label_unified_v9 import blank_comments_keep_bytes as B
IO = '/tmp/claude-0/s/831440846204/scratchpad/io'
CLS = {'WeakAccessMod': 'AccessControl', 'CallToUnknown': 'CallToUnknown'}
SETS = {'smartbugs': ('v22_smartbugs', '/home/user/smartbugs/smartbugs-curated/', 'dfhl_smartbugs_cve'),
        'cve': ('cve_tag', '/home/user/', 'dfhl_smartbugs_cve'),
        'salzano': ('v22_salzano', '/home/user/fsalzano/salzano/', 'salzano'),
        'dappscan': ('v22_dappscan', '/home/user/inpluslab/dappscan/', 'dappscan')}
DFP = set(LE.ANCHOR_ONLY)
ORIG_SOLO = {k: set(v) for k, v in LE.MECHANISM_SOLO.items()}


def policy(p, only=None):
    pids = DFP if only is None else set(only)
    LE.ANCHOR_ONLY = DFP - pids if p in ('VOTE', 'SOLO') else set(DFP)
    LE.MECHANISM_SOLO = {k: set(v) for k, v in ORIG_SOLO.items()}
    if p == 'SOLO':
        for c in ('AccessControl', 'CallToUnknown'):
            LE.MECHANISM_SOLO[c] = LE.MECHANISM_SOLO.get(c, set()) | {x for x in pids if CLS[vuln_type(x)] == c}


_files = {}
def ctx(root, path):
    if path not in _files:
        t = B(open(root + path, encoding='utf-8', errors='replace').read()); _files[path] = (t.split('\n'), FileCtx(t))
    return _files[path]


def bench(name, pols):
    tag, root, rowsf = SETS[name]
    df = {(r['path'], tuple(r['span'])): r['df'] for r in json.load(open('%s/g85_rows_%s.json' % (IO, rowsf)))[name]}
    rows = [json.loads(l) for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt')]
    rows = [r for r in rows if not r.get('excluded')]
    res = {}
    for p, only in pols:
        policy(p, only); c = collections.Counter()
        for r in rows:
            extra = ['%s/%s' % (CLS[vuln_type(x)], x) for x in df.get((r['path'], tuple(r['span'])), [])]
            fired = list(r['fired']) + extra
            g = set(r.get('gold') or [])
            labs = {}
            if any(f.split('/')[0] in CLS.values() for f in fired):
                L, fc = ctx(root, r['path']); s, e = r['span']
                labs = LE.label_one(fired, '\n'.join(L[s - 1:e]), fc)
            for k in CLS.values():
                c[(k, k in labs, k in g)] += 1
        res[(p, only and tuple(only))] = c
    return res


def show(name, res):
    for (p, only), c in res.items():
        line = []
        for k in ('AccessControl', 'CallToUnknown'):
            tp, fp, fn = c[(k, True, True)], c[(k, True, False)], c[(k, False, True)]
            if tp + fp + fn == 0:
                continue
            P = tp / (tp + fp) if tp + fp else 0; R = tp / (tp + fn) if tp + fn else 0
            line.append('%s P%.3f R%.3f F1 %.3f (tp %d fp %d fn %d)' % (k[:6], P, R, 2 * P * R / (P + R) if P + R else 0, tp, fp, fn))
        print('%-9s %-7s %-26s %s' % (name, p, ','.join(only or [])[:26], ' | '.join(line)))


def defi(pols):
    F = {json.loads(l)['path']: json.loads(l) for l in open(IO + '/v2_on.jsonl')}
    BENCH = json.load(open('/home/user/Vuln-solidity/pick_by_class/dfhl_mech_v2/dfhl_mech_v2.json'))
    for p, only in pols:
        policy(p, only); hit = collections.Counter(); n = collections.Counter(); wrong = 0
        for inc in BENCH:
            labs_all = set()
            for s in inc['spans']:
                lo, hi = s['span']
                fired = sorted({'%s/%s' % (f['cls'], f['pid']) for f in F[s['path']]['findings'] if f.get('cls') and f.get('pid') and lo <= f['line'] <= hi})
                L, fc = ctx('/home/user/dfhl_sources_sfy/', s['path'])
                labs_all |= set(LE.label_one(fired, '\n'.join(L[lo - 1:hi]), fc))
            n[inc['cl10']] += 1; hit[inc['cl10']] += inc['cl10'] in labs_all
            wrong += inc['cl10'] == 'OtherLogic' and bool(labs_all & {'AccessControl', 'CallToUnknown'})
        print('DeFi v2  %-7s %-26s AC label reach %d/%d, CTU %d/%d, Reentrancy %d/%d; OtherLogic incidents given AC/CTU labels %d/%d'
              % (p, ','.join(only or [])[:26], hit['AccessControl'], n['AccessControl'], hit['CallToUnknown'], n['CallToUnknown'],
                 hit['Reentrancy'], n['Reentrancy'], wrong, n['OtherLogic']))


if __name__ == '__main__':
    pols = [('CURRENT', None), ('VOTE', None), ('SOLO', None)] + [('SOLO', [x]) for x in sorted(DFP)]
    defi(pols)
    for b in sys.argv[1:] or SETS:
        show(b, bench(b, pols))
