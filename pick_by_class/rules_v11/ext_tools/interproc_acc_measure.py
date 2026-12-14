"""interproc_acc_measure.py - G84. Score the interprocedural detectors (and their union with G83's intra-procedural ones)
against AccessControl gold, beyond the current labels, and on the DeFi mechanism benchmark."""
import os, sys, json, gzip, collections
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11'); sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11/ext_tools')
sys.path.insert(0, '/home/user/Vuln-solidity')
from consensus_tier import wil
from dataflow_acc_measure import load as load_intra, defects_of
IO = '/tmp/claude-0/s/831440846204/scratchpad/io'
SETS = {'smartbugs': ('v22_smartbugs', '/home/user/smartbugs/smartbugs-curated/'), 'cve': ('cve_tag', '/home/user/'),
        'dappscan': ('v22_dappscan', '/home/user/inpluslab/dappscan/'), 'salzano': ('v22_salzano', '/home/user/fsalzano/salzano/')}
NEW = ('DF_UNAUTH_MINT', 'DF_GUARDVAR_WRITE', 'DF_UNVALIDATED_CALLBACK')


def load_ip(name):
    p = '%s/ipacc_%s.json' % (IO, name)
    if not os.path.exists(p): return None
    return {k: {int(l): set(v) for l, v in d.items()} for k, d in json.load(open(p)).items()}


def hits_for(ip, intra, row):
    h = defects_of(ip.get(row['path'], {}), row['span'])
    if intra is not None:
        h |= defects_of(intra.get(row['path'], (0, {}))[1], row['span'])
    return h


def main():
    import label_emit as LE
    from ctx_provenance import FileCtx
    from label_unified_v9 import blank_comments_keep_bytes as B
    for b, (tag, root) in SETS.items():
        IP, IN = load_ip(b), load_intra(b)
        if IP is None: print(b, 'not run'); continue
        c = collections.Counter(); pos = 0; files = {}
        for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt'):
            r = json.loads(l)
            if r.get('excluded'): continue
            g = 'AccessControl' in (r.get('gold') or []); pos += g
            hits = hits_for(IP, IN, r)
            if not hits: continue
            p = r['path']
            if p not in files:
                txt = B(open(root + p, encoding='utf-8', errors='replace').read()); files[p] = (txt.split('\n'), FileCtx(txt))
            L, fc = files[p]
            has = 'AccessControl' in LE.label_one(r['fired'], '\n'.join(L[r['span'][0] - 1:r['span'][1]]), fc)
            keys = set(hits) | ({'NEW3'} if hits & set(NEW) else set()) | {'ALL'}
            for h in keys:
                c[(h, g)] += 1
                if not has: c[(h + ' +', g)] += 1
        print('%-9s AccessControl pos %d' % (b, pos))
        for k in NEW + ('NEW3', 'ALL'):
            tp, fp = c[(k, True)], c[(k, False)]; ntp, nfp = c[(k + ' +', True)], c[(k + ' +', False)]
            if tp + fp: print('   %-24s fires P%.3f lcb%.2f (%d/%d)   beyond current labels: +TP %d +FP %d' % (k, tp / (tp + fp), wil(tp, tp + fp), tp, tp + fp, ntp, nfp))
    IP, IN = load_ip('dfhl'), load_intra('dfhl')
    bench = json.load(open('/home/user/Vuln-solidity/pick_by_class/dfhl_mech_v1/dfhl_mech_v1.json'))
    spans = collections.defaultdict(list)
    for l in gzip.open(IO + '/dfhl_tag/ext_lf_spec.jsonl.gz', 'rt'):
        r = json.loads(l); spans[r['partition']].append(r)
    reach = collections.Counter(); other = collections.Counter()
    for inc in bench:
        if inc['cl10'] is None: continue
        hit = set()
        for row in spans.get(inc['victim'], []):
            hit |= hits_for(IP, IN, row)
        if inc['cl10'] == 'AccessControl':
            reach['n'] += 1; reach['hit'] += bool(hit); reach['new3'] += bool(hit & set(NEW))
            print('   DeFi AC %-8s %-22s %s' % (inc['date'], inc['poc'][:22], sorted(hit) or '-'))
        elif hit:
            other[inc['cl10']] += 1
    # the PoC entry point is not always the defective function (dfhl_mech_v1 README, caveat c): report callbacks of the victim
    for inc in bench:
        if inc['cl10'] != 'AccessControl': continue
        files = {row['path'] for row in spans.get(inc['victim'], [])}
        cb = sorted({(p, ln) for p in files for ln, d in IP.get(p, {}).items() if 'DF_UNVALIDATED_CALLBACK' in d})
        if cb: print('   DeFi AC %-22s DF_UNVALIDATED_CALLBACK on a non-entry function of the victim: %s' % (inc['poc'][:22], cb[:2]))
    print('DeFi bench: AccessControl incidents reached %d of 11 (by the new interprocedural detectors: %d); incidents of other mechanisms hit: %s'
          % (reach['hit'], reach['new3'], dict(other)))


if __name__ == '__main__':
    main()
