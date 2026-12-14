"""dataflow_acc_measure.py - G83. Score ctx_dataflow_acc against AccessControl gold, beyond the current labels, and on
the DeFi mechanism benchmark. Counts only for numbers-only benchmarks."""
import os, sys, json, gzip, collections
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11'); sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11/ext_tools')
sys.path.insert(0, '/home/user/Vuln-solidity')
from consensus_tier import wil
IO = '/tmp/claude-0/s/831440846204/scratchpad/io'
SETS = {'smartbugs': ('v22_smartbugs', '/home/user/smartbugs/smartbugs-curated/'), 'cve': ('cve_tag', '/home/user/'),
        'dappscan': ('v22_dappscan', '/home/user/inpluslab/dappscan/'), 'salzano': ('v22_salzano', '/home/user/fsalzano/salzano/')}
RULES = ('DF_UNAUTH_PAYOUT', 'DF_UNTRUSTED_CREDIT', 'DF_THIRDPARTY_SPEND')


def load(name):
    out = {}
    p = '%s/dfacc_%s.jsonl' % (IO, name)
    if not os.path.exists(p): return None
    for l in open(p):
        o = json.loads(l); out[o['path']] = (o['ast'], {int(k): set(v) for k, v in o['res'].items()})
    return out


def defects_of(res, span):
    s, t = span
    hits = set()
    for ln, d in res.items():
        if s <= ln <= max(s, min(t, s + 3)):        # the function's own start line (the declaration may span lines)
            hits |= d
    return hits


def main():
    import label_emit as LE
    from ctx_provenance import FileCtx
    from label_unified_v9 import blank_comments_keep_bytes as B
    for b, (tag, root) in SETS.items():
        R = load(b)
        if R is None: print(b, 'not run yet'); continue
        c = collections.Counter(); pos = 0; files = {}
        for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt'):
            r = json.loads(l)
            if r.get('excluded'): continue
            g = 'AccessControl' in (r.get('gold') or []); pos += g
            ast, res = R.get(r['path'], (False, {}))
            c['ast_rows'] += ast
            hits = defects_of(res, r['span'])
            if not hits: continue
            p = r['path']
            if p not in files:
                txt = B(open(root + p, encoding='utf-8', errors='replace').read()); files[p] = (txt.split('\n'), FileCtx(txt))
            L, fc = files[p]
            has = 'AccessControl' in LE.label_one(r['fired'], '\n'.join(L[r['span'][0] - 1:r['span'][1]]), fc)
            for h in hits | {'ANY'}:
                c[(h, g)] += 1
                if not has: c[(h + ' NEW', g)] += 1
        print('%-9s AccessControl pos %d (functions with an AST: %d)' % (b, pos, c['ast_rows']))
        for k in RULES + ('ANY',):
            tp, fp = c[(k, True)], c[(k, False)]; ntp, nfp = c[(k + ' NEW', True)], c[(k + ' NEW', False)]
            if tp + fp: print('   %-20s fires P%.3f lcb%.2f (%d/%d)   beyond current labels: +TP %d +FP %d' % (k, tp / (tp + fp), wil(tp, tp + fp), tp, tp + fp, ntp, nfp))
    D = load('dfhl')
    bench = json.load(open('/home/user/Vuln-solidity/pick_by_class/dfhl_mech_v1/dfhl_mech_v1.json'))
    spans = collections.defaultdict(list)
    for l in gzip.open(IO + '/dfhl_tag/ext_lf_spec.jsonl.gz', 'rt'):
        r = json.loads(l); spans[r['partition']].append(r)
    reach = collections.Counter(); other = collections.Counter()
    for inc in bench:
        if inc['cl10'] is None: continue
        hit = set()
        for row in spans.get(inc['victim'], []):
            hit |= defects_of(D.get(row['path'], (False, {}))[1], row['span'])
        if inc['cl10'] == 'AccessControl':
            reach['n'] += 1; reach['hit'] += bool(hit)
            print('   DeFi AC %-8s %-22s %s' % (inc['date'], inc['poc'][:22], sorted(hit) or '-'))
        elif hit:
            other[(inc['cl10'], tuple(sorted(hit)))] += 1
    print('DeFi bench: AccessControl incidents reached %d of %d; on incidents of other mechanisms: %s' % (reach['hit'], reach['n'], dict(other)))


if __name__ == '__main__':
    main()
