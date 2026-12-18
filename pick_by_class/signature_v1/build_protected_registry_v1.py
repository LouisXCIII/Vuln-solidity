"""Unified protected registry for learned_signature_v1 (format protected-registry-v1, built by its own registry_builder so the
fail-closed rules and source pinning apply). One identity JSON per protected source is written to registry_inputs/, then merged.

Identity definitions (signature_rows MUST compute theirs with the same functions, or matching silently fails):
  content_sha256        sha256 of the raw file bytes
  normalized_file_hash  build_sealed_test.norm_hash(source)              (sealed_test_v2 'file_norm_sha1' uses the same)
  function_exact_hash   build_pick_v1.exact_hash(function text)          (function text = build_pick_v1.func_text)
  function_abstract_hash build_pick_v1.abstract_hash(function text), only for functions >= 40 tokens
  family / repository / file_pair_id   as named by each source
Policy: whole-pool references (pairs_v3, GATE98 t2, DHL >= 2025, Zellic D3, SmartBugs-curated, Salzano, SCRUBD, independent, handlabel)
contribute function hashes only for functions >= 40 tokens (short boilerplate such as ERC20 getters would otherwise block most of the
corpus); the release_v2 evaluation items contribute their exact item function at any length. File-level and family identities are
always included. Usage (from dataset/): python3 pick_by_class/signature_v1/build_protected_registry_v1.py <path to learned_signature_v1 parent>"""
import os, re, sys, json, gzip, glob, hashlib, collections, importlib
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; OUT = D + '/pick_by_class/signature_v1/'
sys.path.insert(0, D); sys.path.insert(0, D + '/pick_by_class'); sys.path.insert(0, D + '/pick_by_class/formal_check_mutation_v2')
import build_sealed_test as BS, build_pick_v1 as BP, check_external_pool as CP
EB = D + '/external_benchmarks'; MIN_TOK = 40
def ident(): return collections.defaultdict(set)
def add_file(I, raw, src, fam=None, min_tok=MIN_TOK):
    I['content_sha256'].add(hashlib.sha256(raw).hexdigest()); I['normalized_file_hash'].add(BS.norm_hash(src))
    if fam: I['family'].add(fam)
    for f in BP.functions(src):
        code = BP.func_text(src, f)
        if len(BP.toks(code)) >= min_tok:
            I['function_exact_hash'].add(BP.exact_hash(code)); I['function_abstract_hash'].add(BP.abstract_hash(code))
def add_path(I, p, fam=None):
    raw = open(p, 'rb').read()
    for src in CP.sources_of(p): add_file(I, raw, src, fam)
def dump(name, I, note):
    os.makedirs(OUT + 'registry_inputs', exist_ok=True)
    json.dump({'source': name, 'note': note, 'identities': {k: sorted(v) for k, v in I.items()}}, open(OUT + 'registry_inputs/%s.json' % name, 'w'))
    print(name, {k: len(v) for k, v in I.items()}, flush=True)
# 1. pairs_v3 val/test/sealed
I = ident()
for r in map(json.loads, gzip.open(D + '/u1/pairs_v3/pair_contract_v3.jsonl.gz', 'rt')):
    if r['split'] in ('val', 'test', 'sealed'):
        for k in ('before_file', 'after_file'): add_file(I, r[k].encode('utf-8', 'surrogateescape'), r[k])
        I['family'].add(r['family']); I['repository'].add(r['repo']); I['file_pair_id'].add(r['file_pair_id'])
dump('pairs_v3_eval', I, 'pairs_v3 val/test/sealed: both sides, family, repo, file_pair_id')
# 2. GATE98 t2 and DHL >= 2025
I = ident()
for r in map(json.loads, open(CP.EV + '/gate98_2026-12-06/t2_scores.jsonl')): add_path(I, r['src'])
dump('gate98_t2', I, 'GATE98 tier-2 sources')
I = ident()
for r in json.load(open(D + '/u1/dhl_indep_topup_candidates.json'))['candidates']:
    if r['month'] >= '2025-01':
        for f in r['files']:
            p = os.path.join(D, f['disk_path'])
            if os.path.exists(p): add_path(I, p, 'dhl:' + os.path.basename(str(r.get('exploit') or '')).replace('_exp.sol', ''))
I['family'].discard('dhl:')
dump('dhl_2025', I, 'DeFiHackLabs incidents from 2025-01 (H3)')
# 3. sealed_test_v2 (hash-only by design)
I = ident(); SEAL = collections.defaultdict(set)
for l in open(EB + '/_runs/sealtest/deliverables/sealed_test_v2/sealed_hashes_v2.txt'):
    if l.startswith('#') or not l.strip(): continue
    k, h, _ = l.rstrip('\n').split('\t'); SEAL[k].add(h.lower())
I['normalized_file_hash'] |= SEAL['file_norm_sha1']; I['content_sha256'] |= SEAL['file_sha256'] | SEAL['file_sha256_original']
dump('sealed_test_v2', I, 'hash-only seal (H2); contract_norm_sha1 / address / function_key kinds are not registry fields — the formal release check covers them')
# 4. sealed_test_contest_v1 held families
I = ident()
for h in json.load(open(EB + '/sealed_test_contest_v1/TEST_MANIFEST.json'))['families_held']: I['family'] |= {h, 'contest:' + h}
dump('sealed_test_contest_v1', I, 'held contest families (plain and contest:-prefixed)')
# 5. release_v2 evaluation items (exact item functions at any length)
I = ident()
for fn in ('eval_agent_gold', 'eval_v7v8_reserve'):
    for r in map(json.loads, gzip.open(D + '/pick_by_class/release_v2_2026-12-16/%s.jsonl.gz' % fn, 'rt')):
        if r.get('code'):
            I['function_exact_hash'].add(BP.exact_hash(r['code']))
            if len(BP.toks(r['code'])) >= MIN_TOK: I['function_abstract_hash'].add(BP.abstract_hash(r['code']))
        if r.get('family'): I['family'].add(r['family'])
dump('release_v2_eval', I, 'eval_agent_gold + eval_v7v8_reserve item functions and families')
# 6. Zellic D3 (H1 holdout pool)
I = ident()
for d in glob.glob(EB + '/zellic_d3/files/*/'):
    for p in glob.glob(d + '*'):
        if p.endswith('.sol') or p.endswith('contract.json'): add_path(I, p, 'd3:' + os.path.basename(d.rstrip('/')))
dump('zellic_d3', I, 'Zellic D3 pool (H1 / Track-2 holdout); family = d3:<id>')
# 7. other protected corpora by directory
for name, dirs in (('smartbugs_curated', ['smartbugs-curated', 'smartbugs_curated_dl']), ('salzano2025', ['salzano2025']), ('scrubd', ['scrubd']),
                   ('independent', ['independent_test', 'independent_slices', 'indep_split_v1']), ('handlabel', sorted(os.path.basename(x) for x in glob.glob(EB + '/handlabel_slices*'))),
                   ('sealed_test_v1', ['sealed_test_v1'])):
    I = ident(); n = 0
    for dd in dirs:
        for dp, _, fns in os.walk(os.path.join(EB, dd)):
            for b in fns:
                if b.endswith('.sol'): add_path(I, os.path.join(dp, b)); n += 1
    dump(name, I, '%d .sol files under %s' % (n, ', '.join(dirs)))
# merge with the module's own fail-closed builder
sys.path.insert(0, sys.argv[1]); RB = importlib.import_module('learned_signature_v1.registry_builder')
reg = RB.build_registry('cl10-protected-v1-2026-12-18', sorted(glob.glob(OUT + 'registry_inputs/*.json')))
json.dump(reg, open(OUT + 'protected_registry.json', 'w'), ensure_ascii=False, indent=1, sort_keys=True)
print('registry', {k: len(v) for k, v in reg['identities'].items()}, 'sources', len(reg['sources']))
