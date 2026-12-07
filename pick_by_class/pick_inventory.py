"""Usage: python3 -I pick_by_class/pick_inventory.py   (reads only TRAIN-eligible label files; writes pick_inventory.json)
Per-class inventory across every labelled source on the machine (TRAIN-eligible only).
Reserved for evaluation and therefore never picked: pairs_v3 val/test/sealed, SCRUBD, Salzano 2025, SmartBugs-curated,
handlabel_slices*, independent_test, sealed_test*, sealed_dhl2025 (DHL >= 2025). Synthetic injection sets are not picked.
Class of a contest finding = the project's own title rules (taxonomy_v2 rules_v2 + V2MAP + TIGHT, copied from
expanded_gold_build.map_classes) so the mapping is identical to contest_gold_pool / expanded_gold_pool.
'safe' = family is a pairs_v3 TRAIN family (or the source has no contest family); 'check' = contest family that is not a
TRAIN family: it may belong to val/test/sealed, so the formal session must clear it by family/hash before use."""
import sys, os, re, json, gzip, csv, collections
B = os.environ.get('DATASET_DIR', os.path.dirname(os.path.dirname(os.path.abspath(__file__)))) + '/'   # .../trainning/dataset/
HERE = os.path.dirname(os.path.abspath(__file__))
CL = ['Reentrancy', 'UncheckedCall', 'UnusedReturn', 'IntegerOU', 'Timestamp', 'TOD', 'AccessControl', 'CallToUnknown', 'DoS', 'DoSGas']
_rv2 = {}; exec(compile(open(B + 'external_benchmarks/_runs/taxonomy_v2/rules_v2.py').read(), 'rules_v2', 'exec'), _rv2)
V2MAP = {'FrontRunning': 'TOD', 'MissingSlippageDeadline': 'TOD', 'UnsafeERC20': 'UnusedReturn', 'UncheckedCall': 'UnusedReturn',
         'IntegerOverflow': 'IntegerOU', 'UnsafeCast': 'IntegerOU', 'DoSRevert': 'DoS', 'DoSUnboundedLoop': 'DoSGas',
         'ArbitraryCall': 'CallToUnknown', 'Reentrancy': 'Reentrancy', 'AccessControl': 'AccessControl',
         'ProxyInitializer': 'AccessControl', 'BlockTimestampRandomness': 'Timestamp'}
TIGHT = {'DoSUnboundedLoop': re.compile(r'unbound|out[- ]of[- ]gas|block gas limit|gas grief|\bdos\b|denial|too many (?:epochs|items|entries|'
                                        r'users|elements|orders|positions|tokens|loans|deposits|rewards)|array .{0,20}(?:grow|large)|'
                                        r'large array|gas limit (?:dos|reached)|maximum gas', re.I),
         'BlockTimestampRandomness': re.compile(r'not (?:truly |really )?random|predictab|prevrandao|blockhash|block\.difficulty|'
                                                r'(?:weak|insecure|bad|manipulable) (?:source of )?random|source of random|'
                                                r'manipulat\w* .{0,25}(?:random|timestamp)|(?:miner|validator)s? can', re.I)}
UNSAFE_NOREBAS = re.compile(_rv2['CANDIDATES'][[c[0] for c in _rv2['CANDIDATES']].index('UnsafeERC20')][1].replace(r'rebas(?:e|ing|able)|', ''), re.I)
REBAS_TOKEN = re.compile(r'rebas\w*[/ \w-]{0,40}tokens?|tokens? .{0,20}rebas', re.I)

def map_title(title, desc=''):
    t = re.sub(r'\s+', ' ', title or ''); t = re.sub(r'\b\w*Permissionless\w+', 'X', t)
    raw, _, _ = _rv2['classify'](t, desc or '')
    if raw in TIGHT and not TIGHT[raw].search(t.replace('`', '')):
        h = [x for x in _rv2['title_hits'](t) if x != raw]; raw = (h[0] + '*') if h else 'none*'
    if raw == 'UnsafeERC20' and not UNSAFE_NOREBAS.search(t.replace('`', '')) and not REBAS_TOKEN.search(t): raw = 'none*'
    c = V2MAP.get(raw.rstrip('*'))
    if c and raw.endswith('*') and raw.rstrip('*') in TIGHT and not TIGHT[raw.rstrip('*')].search(t.replace('`', '')): c = None
    return c

SWC = {'101': 'IntegerOU', '104': 'UncheckedCall', '107': 'Reentrancy', '114': 'TOD', '116': 'Timestamp', '120': 'Timestamp',
       '113': 'DoS', '128': 'DoSGas', '105': 'AccessControl', '106': 'AccessControl', '115': 'AccessControl', '112': 'CallToUnknown'}
DHL_RX = [('Reentrancy', r're-?entran'), ('IntegerOU', r'overflow|underflow'),
          ('CallToUnknown', r'arbitrary (?:external )?call|arbitrary .{0,15}call|delegatecall|untrusted (?:call|input)|calldata'),
          ('AccessControl', r'access control|unprotected|unauthori|missing (?:auth|access|check|modifier|permission)|lack of (?:access|auth|permission)|'
                            r'initiali[sz]|anyone can|privilege|permission|onlyowner|ownership'),
          ('TOD', r'front-?run|sandwich|\bmev\b'), ('Timestamp', r'timestamp|randomness|random number|predictable'),
          ('UncheckedCall', r'unchecked (?:return|call)'), ('DoS', r'\bdos\b|denial')]
DHL_RX = [(c, re.compile(p, re.I)) for c, p in DHL_RX]

T = collections.defaultdict(lambda: collections.Counter())    # T[(source, tier)][class/key]
def add(src, tier, cls, key='pos', n=1): T[(src, tier)][(cls, key)] += n

# 1) pairs_v3 TRAIN (fix pairs): before side vulnerable, after side fixed
rows = [json.loads(l) for l in gzip.open(B + 'u1/pairs_v3/pair_contract_v3.jsonl.gz', 'rt') if '"split": "train"' in l]
train_fams = {r['family'] for r in rows}; seen = set(); other = 0
for r in rows:
    k = (r['file_pair_id'], r['before_file_sha256'])
    if k in seen: continue
    seen.add(k); c = map_title(r.get('issue_title', ''))
    if c: add('pairs_v3 train (cặp lỗi/sửa)', 'FIX', c, 'pos'); add('pairs_v3 train (cặp lỗi/sửa)', 'FIX', c, 'neg_after_fix')
    else: other += 1
pairs_other = other
# 2) contest_gold_pool + expanded_gold_pool (function units, class from the same title rules)
hs = set()
for f, nm in (('contest_gold_pool.jsonl.gz', 'contest_gold_pool'), ('expanded_gold_pool.jsonl.gz', 'expanded_gold_pool')):
    for l in gzip.open(B + f, 'rt'):
        u = json.loads(l)
        if u['h'] in hs: continue
        hs.add(u['h']); lab = json.loads(u['labels']) if isinstance(u['labels'], str) else u['labels']
        tier = 'safe' if u['family'] in train_fams else 'check'
        if lab:
            for c in lab: add('audit findings (contest/giant, cấp hàm)', 'AUDIT-' + tier, c, 'pos')
        else:
            add('audit findings (contest/giant, cấp hàm)', 'AUDIT-' + tier, '_all', 'neg_same_contest_uncited')
# 3) zhang / erebus-redgiant real front-running
z = json.load(open(B + 'zhang_tod_gold.json'))
add('erebus-redgiant (front-run thật)', 'EXPLOIT', 'TOD', 'pos', len(z)); add('erebus-redgiant (front-run thật)', 'EXPLOIT', 'TOD', 'contracts', len({x['rel'] for x in z}))
add('erebus-redgiant (front-run thật)', 'EXPLOIT', 'TOD', 'distinct_contract_names', len({x['contract'] for x in z}))
# 4) DeFiHackLabs exploited functions, < 2025 only (>= 2025 is sealed)
titles = json.load(open(B + 'u1/dhl_readme_titles.json'))
dhl_other = collections.Counter()
for l in open(B + 'u1/dhl_exploited_fns.jsonl'):
    e = json.loads(l)
    if e['month'] >= '2025-01': continue
    t = titles.get(e['exploit'], ''); cls = next((c for c, rx in DHL_RX if rx.search(t)), None)
    if cls: add('DeFiHackLabs < 2025 (vụ hack thật)', 'EXPLOIT', cls, 'pos')
    else: dhl_other[t[:60]] += 1
# 5) CVE Smart Contracts (function-level localisation)
cve = json.load(open(B + 'external_benchmarks/raw_downloads/cve_smart_contracts/cve.json'))['records']
cve_fn = collections.defaultdict(set)
for k, r in cve.items():
    sw = (((r.get('labels') or {}).get('SWC') or {}).get('primary') or {}).get('id', '') or ''; sw = sw.replace('SWC-', '')
    c = SWC.get(sw)
    if not c: add('CVE Smart Contracts (cấp hàm)', 'CVE', 'other', 'pos'); continue
    for loc in ((r.get('localization') or {}).get('locations') or []):
        cve_fn[c].add((loc.get('contract'), (loc.get('function') or {}).get('signature')))
    add('CVE Smart Contracts (cấp hàm)', 'CVE', c, 'pos')
for c, s in cve_fn.items(): add('CVE Smart Contracts (cấp hàm)', 'CVE', c, 'distinct_contract_fn', len(s))
# 6) CGT (manually verified, contract level); drop SmartBugs-curated (test) and synthetic sets, and any fp_sol seen in them
rd = list(csv.reader(open(B + 'external_benchmarks/cgt/consolidated.csv'), delimiter=';')); h = rd[0]; cg = [dict(zip(h, x)) for x in rd[1:]]
banned_sets = {'SBcurated', 'SolidiFI'}; banned_fp = {r['fp_sol'] for r in cg if r['dataset'] in banned_sets and r['fp_sol']}
cg_seen = collections.defaultdict(set)
for r in cg:
    if r['dataset'] in banned_sets or r['fp_sol'] in banned_fp: continue
    c = SWC.get(r['swc'])
    if not c: continue
    key = 'pos' if r['property_holds'] == 't' else 'neg_verified'
    if (r['fp_sol'] or r['id'], key) in cg_seen[c]: continue
    cg_seen[c].add((r['fp_sol'] or r['id'], key)); add('CGT (người kiểm, cấp contract)', 'HUMAN-old', c, key)

out = {}
for (src, tier), cnt in sorted(T.items()):
    out['%s | %s' % (src, tier)] = {('%s:%s' % k): v for k, v in sorted(cnt.items())}
out['_notes'] = dict(train_families=len(train_fams), pairs_v3_train_unique=len(seen), pairs_v3_title_unmapped=pairs_other,
                     dhl_unmapped_top=dhl_other.most_common(12), cve_records=len(cve))
json.dump(out, open(os.path.join(HERE, 'pick_inventory.json'), 'w'), indent=1, ensure_ascii=False)
# per-class table: positives by source family
tab = collections.defaultdict(lambda: collections.Counter())
for (src, tier), cnt in T.items():
    for (c, key), v in cnt.items():
        if key == 'pos' and c in CL: tab[c]['%s|%s' % (src.split(' (')[0], tier)] += v
print(json.dumps(out['_notes'], ensure_ascii=False))
for c in CL: print('%-13s' % c, dict(tab[c]))
for (src, tier), cnt in sorted(T.items()):
    neg = {k[1]: v for k, v in cnt.items() if k[1] != 'pos' and k[1] not in ('contracts', 'distinct_contract_names', 'distinct_contract_fn')}
    if neg: print('NEG', src, tier, collections.Counter({k: v for k, v in [(kk[1], vv) for kk, vv in cnt.items() if kk[1].startswith('neg')]}) )
