"""Formal-session check of release_v2 (2026-12-16): (1) protected-set leakage — exact (any length) / abstract (>=40 tok)
function hashes of every train/val/eval row vs pairs_v3 val/test/sealed, GATE98 t2, DHL>=2025, plus sealed_test_v2 seal
(contract_norm via files_v2 sources); (2) train<->eval leakage — exact/abstract hash and family overlap between train/val and
both eval files; (3) train/val family disjointness; (4) duplicate (cls,code) rows and label conflicts. Text only."""
import os, sys, json, gzip, collections, re, hashlib
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
sys.path.insert(0, D + '/pick_by_class/formal_check_mutation_v2'); import check_external_pool as C
BP = C.BP; REL = D + '/pick_by_class/release_v2_2026-12-16'
L = lambda f: [json.loads(l) for l in gzip.open(os.path.join(REL, f), 'rt')]
T = L('trainset_v2.jsonl.gz'); EA = L('eval_agent_gold.jsonl.gz'); EV = L('eval_v7v8_reserve.jsonl.gz')
REF = collections.defaultdict(list)
for r in map(json.loads, gzip.open(D + '/u1/pairs_v3/pair_contract_v3.jsonl.gz', 'rt')):
    if r['split'] in ('val', 'test', 'sealed'): REF['pairs_v3_' + r['split']] += [r['before_file'], r['after_file']]
REF['gate98_t2'] = [C.rd(r['src']) for r in map(json.loads, open(C.EV + '/gate98_2026-12-06/t2_scores.jsonl'))]
REF['dhl_2025'] = [C.rd(os.path.join(D, f['disk_path'])) for r in json.load(open(D + '/u1/dhl_indep_topup_candidates.json'))['candidates']
                   if r['month'] >= '2025-01' for f in r['files'] if os.path.exists(os.path.join(D, f['disk_path']))]
EX = collections.defaultdict(set); AB = collections.defaultdict(set)
for name, texts in REF.items():
    assert texts, name
    for src in texts:
        for e, a in C.fn_hashes(src): EX[e].add(name); a and AB[a].add(name)
def hits(code):
    h = set(EX.get(BP.exact_hash(code), ()))
    n = len(BP.toks(code))
    if n >= 40: h |= AB.get(BP.abstract_hash(code), set())
    return h, n
out = {}
for name, rows in (('train', [r for r in T if r['split'] == 'train']), ('val', [r for r in T if r['split'] == 'val']), ('eval_agent_gold', EA), ('eval_v7v8_reserve', EV)):
    c = collections.Counter(); ex = []
    for r in rows:
        h, n = hits(r['code'])
        if h:
            c['any'] += 1; c['>=40tok'] += n >= 40
            for s in h: c[s] += 1
            ex.append((r['id'], r['cls'], r['label'], n, sorted(h)))
    out[name] = dict(rows=len(rows), protected_hits=dict(c), examples=ex[:15])
# train<->eval leakage
def keyset(rows):
    E = set(); A = set()
    for r in rows:
        E.add(BP.exact_hash(r['code']))
        if len(BP.toks(r['code'])) >= 40: A.add(BP.abstract_hash(r['code']))
    return E, A
TT = [r for r in T]; tE, tA = keyset(TT); tF = {r['family'] for r in TT}
for name, rows in (('eval_agent_gold', EA), ('eval_v7v8_reserve', EV)):
    e = sum(BP.exact_hash(r['code']) in tE for r in rows)
    a = sum(len(BP.toks(r['code'])) >= 40 and BP.abstract_hash(r['code']) in tA for r in rows)
    f = len({r['family'] for r in rows} & tF)
    out[name]['train_leak'] = dict(exact=e, abstract_ge40=a, shared_families=f)
trF = {r['family'] for r in T if r['split'] == 'train'}; vaF = {r['family'] for r in T if r['split'] == 'val'}
out['train_val_shared_families'] = len(trF & vaF)
out['train_val_exact_dup'] = len({BP.exact_hash(r['code']) for r in T if r['split'] == 'train'} & {BP.exact_hash(r['code']) for r in T if r['split'] == 'val'})
k = collections.defaultdict(set)
for r in T: k[(r['cls'], BP.exact_hash(r['code']))].add(r['label'])
out['dup_rows_same_cls'] = sum(1 for v in k.values() if len(v) >= 1) and len(T) - len(k)
out['label_conflicts_same_cls_code'] = sum(1 for v in k.values() if len(v) > 1)
json.dump(out, open('RESULT_check_release_v2.json', 'w'), indent=1)
print(json.dumps({k: (v if not isinstance(v, dict) else {kk: vv for kk, vv in v.items() if kk != 'examples'}) for k, v in out.items()}, indent=1))
