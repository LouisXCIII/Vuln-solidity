"""Are the holdout-eligible VULN families independent of each other? (formal session, 2026-12-22; read-only)
Family-wise 98 % @ 0 FP with Bonferroni assumes the n eligible VULN families per class are independent trials. Near-identical contracts
(token templates, forks) are one trial counted many times. Per class, VULN families = CGT eligible with property_holds all 't' for the
class (consolidated.csv, swc -> CL10 as the ML session's table) + witness eligible with label VULN (WITNESS_FAMILY_META.json).
Links between two families (both measured on functions >= 40 tokens, boilerplate excluded = exact or abstract hash in >= 5 files of the
combined CGT + witness pool):
  A  share any non-boilerplate function by abstract hash (same rule as the train-side any-function leak check)
  F  file-level: Jaccard of their non-boilerplate abstract-hash sets >= 0.5 (near-identical contracts)
  T  templates incl. boilerplate: Jaccard of ALL >= 40-token abstract hashes >= 0.8, or identical normalised file (AT = A or T)
Connected components per class = effective independent families. Output: RESULT_holdout_independence.json.
  python3 pick_by_class/formal_check_release_weak_v1/holdout_independence.py"""
import os, sys, csv, json, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; R = D + '/pick_by_class/release_weak_v1'
OUT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, D + '/pick_by_class/formal_check_mutation_v2'); import check_external_pool as CP
sys.path.insert(0, R); import holdout_clone_check as H
BP = CP.BP; MINTOK, DFMAX = 40, 5
SWC = {'101': 'IntegerOU', '114': 'TOD', '113': 'DoS', '104': 'UncheckedCall', '107': 'Reentrancy', '105': 'AccessControl',
       '106': 'AccessControl', '115': 'AccessControl', '112': 'CallToUnknown', '116': 'Timestamp', '128': 'DoSGas'}

def fnhashes(src):
    out = set()
    try: fl = BP.functions(src)
    except Exception: return out
    for f in fl:
        try: code = BP.func_text(src, f)
        except Exception: continue
        if len(BP.toks(code)) >= MINTOK: out.add((BP.exact_hash(code), BP.abstract_hash(code)))
    return out

cg = json.load(open(R + '/CGT_PHASE1_PLAN.json')); CE = set(cg['eligible'])
vals = collections.defaultdict(set)
for r in csv.DictReader(open(D + '/external_benchmarks/cgt/consolidated.csv'), delimiter=';'):
    c = SWC.get(r['swc'])
    if c: vals[('cgt:' + r['fp_sol'][:16], c)].add(r['property_holds'])
src = {}
for a in map(json.loads, open(D + '/pick_by_class/tiered_corpus_v1/CGT_holdout_anchor_set.jsonl')):
    p = D + '/external_benchmarks/cgt/source/' + a['fp_sol'] + '.sol'
    if os.path.exists(p): src[a['family']] = CP.rd(p)
meta = json.load(open(R + '/WITNESS_FAMILY_META.json')); WE = set(json.load(open(R + '/WITNESS_PLAN.json'))['eligible'])
wit, _, _ = H.resolve()
for fam, s in wit: src.setdefault(fam, s)
VULN = collections.defaultdict(set)
for (fam, c), v in vals.items():
    if fam in CE and v == {'t'}: VULN[c].add(fam)
for fam, m in meta.items():
    if fam in WE and str(m.get('label', '')).upper().startswith('VULN') and m.get('cl10'): VULN[m['cl10']].add(fam)
allf = set().union(*VULN.values()); FH = {f: fnhashes(src[f]) for f in allf if f in src}
# boilerplate over the whole combined pool (all CGT anchors with source + all resolved witness files)
dfe, dfa = collections.Counter(), collections.Counter()
for f, s in src.items():
    hs = FH[f] if f in FH else fnhashes(s)
    for e in {h[0] for h in hs}: dfe[e] += 1
    for a in {h[1] for h in hs}: dfa[a] += 1
NB = {f: {a for e, a in hs if dfe[e] < DFMAX and dfa[a] < DFMAX} for f, hs in FH.items()}

import re, hashlib
def CP_ws(s): return hashlib.md5(re.sub(r'\s+', '', re.sub(r'//[^\n]*|/\*.*?\*/', '', s, flags=re.S)).encode('utf-8', 'surrogateescape')).hexdigest()

def components(fams, linked):
    par = {f: f for f in fams}
    def find(x):
        while par[x] != x: par[x] = par[par[x]]; x = par[x]
        return x
    for a, b in linked: par[find(a)] = find(b)
    return collections.Counter(find(f) for f in fams)

res = {}
for c, fams in sorted(VULN.items()):
    fams = sorted(f for f in fams if f in NB)
    inv = collections.defaultdict(list)
    for f in fams:
        for a in NB[f]: inv[a].append(f)
    la = {(x, y) for fl in inv.values() for i, x in enumerate(fl) for y in fl[i + 1:]}
    lf = {(x, y) for x, y in la if len(NB[x] & NB[y]) / max(1, len(NB[x] | NB[y])) >= 0.5}
    # T: whole-contract templates incl. boilerplate - Jaccard of ALL >= 40-token abstract hashes >= 0.8, or identical normalised file
    AL = {f: {a for e, a in FH[f]} for f in fams}; inv2 = collections.defaultdict(list)
    for f in fams:
        for a in AL[f]: inv2[a].append(f)
    cand = collections.Counter((x, y) for fl in inv2.values() if len(fl) < 2000 for i, x in enumerate(fl) for y in fl[i + 1:])
    lt = {(x, y) for (x, y), n in cand.items() if n / max(1, len(AL[x] | AL[y])) >= 0.8}
    ws = collections.defaultdict(list)
    for f in fams: ws[CP_ws(src[f])].append(f)
    lt |= {(fl[0], y) for fl in ws.values() for y in fl[1:]}
    ct = components(fams, la | lt)
    ca, cf = components(fams, la), components(fams, lf)
    res[c] = dict(vuln_families=len(VULN[c]), with_source=len(fams), no_nonboilerplate_fn=sum(1 for f in fams if not NB[f]),
                  effective_A_any_shared_fn=len(ca), largest_A=max(ca.values()) if ca else 0,
                  effective_F_file_jaccard=len(cf), largest_F=max(cf.values()) if cf else 0,
                  effective_AT_incl_templates=len(ct), largest_AT=max(ct.values()) if ct else 0,
                  by_source={k: sum(1 for f in fams if f.startswith(k)) for k in ('cgt:', 'cve:', 'gg:', 'scbench')})
    print(c, json.dumps(res[c]), flush=True)
json.dump(res, open(OUT + '/RESULT_holdout_independence.json', 'w'), indent=1)
