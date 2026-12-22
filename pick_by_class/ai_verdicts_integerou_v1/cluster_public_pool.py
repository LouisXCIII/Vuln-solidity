"""Independent clusters per class on the PUBLIC pools, with the AT rule of formal_check_release_weak_v1/holdout_independence.py (main):
  A  two contracts share a non-boilerplate function (>= 40 tokens, abstract hash; boilerplate = exact or abstract hash in >= 5 files)
  T  Jaccard of all >= 40-token abstract hashes >= 0.8, or identical normalised file          AT = connected components of A or T
No holdout, split or eligibility list is read, so the counts are the supply BEFORE the train-clone filter that only local can apply.
Pools: CGT rows with property_holds all 't' (SolidiFI = injected bugs and SmartBugs-curated excluded), the 485 CVE SWC-101 rows, and
optionally Gas Gauge (331 rows). Sources are not redistributed.
  python3 -I cluster_public_pool.py --cgt <gsalzer/cgt> --cve <smartbugs/CVE-Smart-Contracts> [--gasgauge <gasgauge.github.io>] --out clusters.json
"""
import argparse, collections, csv, glob, hashlib, json, os, re

HERE = os.path.dirname(os.path.abspath(__file__)); PBC = os.path.dirname(HERE); TC = os.path.join(PBC, 'tiered_corpus_v1')
SWC = {'101': 'IntegerOU', '114': 'TOD', '113': 'DoS', '104': 'UncheckedCall', '107': 'Reentrancy', '105': 'AccessControl',
       '106': 'AccessControl', '115': 'AccessControl', '112': 'CallToUnknown', '116': 'Timestamp', '128': 'DoSGas'}
EXCLUDED = {'SolidiFI', 'SBcurated'}
MINTOK, DFMAX = 40, 5


def helpers():
    """Solidity helpers of build_pick_v1.py without its local-only imports."""
    s = open(os.path.join(PBC, 'build_pick_v1.py')).read()
    ns = {'re': re, 'hashlib': hashlib}
    exec(s[s.index('# ------------------------------------------------------------------ Solidity helpers'):s.index('CALLKW =')], ns)
    return ns


H = helpers()
rd = lambda p: open(p, encoding='utf-8', errors='ignore').read()


def fn_hashes(src):
    codes = [H['func_text'](src, f) for f in H['functions'](src)]
    return {(H['exact_hash'](c), H['abstract_hash'](c)) for c in codes if len(H['toks'](c)) >= MINTOK}


def ws(s):
    s = re.sub(r'//[^\n]*|/\*.*?\*/', '', s, flags=re.S)
    return hashlib.md5(re.sub(r'\s+', '', s).encode('utf-8', 'surrogateescape')).hexdigest()


def components(fams, links):
    par = {f: f for f in fams}
    def find(x):
        while par[x] != x: par[x] = par[par[x]]; x = par[x]
        return x
    for a, b in links: par[find(a)] = find(b)
    return {f: find(f) for f in fams}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--cgt', required=True); ap.add_argument('--cve', required=True); ap.add_argument('--gasgauge'); ap.add_argument('--out', required=True)
    a = ap.parse_args()
    src, holds, sets = {}, collections.defaultdict(set), collections.defaultdict(set)
    for r in csv.DictReader(open(os.path.join(a.cgt, 'consolidated.csv')), delimiter=';'):
        f = 'cgt:' + r['fp_sol'][:16]; sets[f].add(r['dataset']); p = os.path.join(a.cgt, 'source', r['fp_sol'] + '.sol')
        if f not in src and os.path.exists(p): src[f] = rd(p)
        if r['swc'] in SWC: holds[(f, SWC[r['swc']])].add(r['property_holds'])
    src = {f: s for f, s in src.items() if not sets[f] & EXCLUDED}
    vuln = collections.defaultdict(set)
    for (f, c), v in holds.items():
        if v == {'t'} and f in src: vuln[c].add(f)
    for r in map(json.loads, open(os.path.join(TC, 'ENRICH_cve_integerou_manifest.jsonl'))):
        src[r['family']] = rd(os.path.join(a.cve, 'data', 'contract_sources', r['cve_id'] + '.sol')); vuln['IntegerOU'].add(r['family'])
    if a.gasgauge:
        files = {os.path.basename(p).lower(): p for p in glob.glob(a.gasgauge + '/**/*.sol', recursive=True)}
        for r in map(json.loads, open(os.path.join(TC, 'REVIEW_PACKET_dosgas_gasgauge_runtime.verdicts.jsonl'))):
            src[r['uid']] = rd(files[r['source_file'].lower()]); vuln['DoSGas'].add(r['uid'])
    fh = {f: fn_hashes(s) for f, s in src.items()}
    dfe, dfa = collections.Counter(), collections.Counter()
    for h in fh.values():
        dfe.update({e for e, _ in h}); dfa.update({x for _, x in h})
    nb = {f: {x for e, x in h if dfe[e] < DFMAX and dfa[x] < DFMAX} for f, h in fh.items()}
    al = {f: {x for _, x in h} for f, h in fh.items()}
    out = {}
    for c, fams in sorted(vuln.items()):
        inv, inv2, same = (collections.defaultdict(list) for _ in range(3))
        for f in sorted(fams):
            for x in nb[f]: inv[x].append(f)
            for x in al[f]: inv2[x].append(f)
            same[ws(src[f])].append(f)
        link = {(x, y) for l in inv.values() for i, x in enumerate(l) for y in l[i + 1:]}
        n = collections.Counter((x, y) for l in inv2.values() for i, x in enumerate(l) for y in l[i + 1:])
        link |= {k for k, m in n.items() if m / len(al[k[0]] | al[k[1]]) >= 0.8} | {(l[0], y) for l in same.values() for y in l[1:]}
        out[c] = components(fams, link); size = collections.Counter(out[c].values())
        print('%-14s families %5d  AT clusters %4d  largest %d' % (c, len(fams), len(size), max(size.values())))
    json.dump(out, open(a.out, 'w'), indent=0, sort_keys=True)


if __name__ == '__main__':
    main()
