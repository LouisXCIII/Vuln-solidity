"""Dedup of the sealed >=2025 DHL exploit set (14 contracts, formal FINAL) against every training pool, before sealing.
Per victim contract (own code only; OZ/lib/interfaces skipped):
  body_seen  = fraction of its functions whose normalized body is in (U1 T2-train function texts U pair train/val bodies)
  dapt_hit   = DAPT corpus files whose normalized text CONTAINS a victim function body (>=200 chars normalized); entry fn flagged
  hash_seen  = victim file sha256 in v11/v12 train contents (unified_corpus_v9 MANIFEST raw/content sha + v12B train content_sha256)
strict-clean = body_seen < 0.5 AND no DAPT containment of the entry fn AND not hash_seen."""
import gzip, json, re, os, glob, hashlib, collections
V = 'external_benchmarks/raw_downloads/weak_class/dhl_victims_etherscan'
def norm(t): return re.sub(r'\s+', '', re.sub(r'//[^\n]*|/\*.*?\*/', ' ', t, flags=re.S))
def nb(t): return hashlib.sha1(norm(t).encode('utf-8', 'ignore')).hexdigest()
SEAL = {'2025-01/ODOS_exp.sol': 'isValidSigImpl', '2025-08/Bebop_dex_exp.sol': 'settle', '2026-05/LegendaryMoneyMonNft_exp.sol': 'cliamRewred',
        '2026-05/MureDistribution_exp.sol': 'distribute', '2025-07/AvaxBIFKNPair_exp.sol': 'flashSwap', '2026-05/NewMarketTrading_exp.sol': 'expressExecuteWithToken',
        '2025-06/BankrollNetwork_exp.sol': None, '2025-06/GradientMakerPool_exp.sol': None, '2025-06/ResupplyFi_exp.sol': None, '2025-07/SWAPPStaking_exp.sol': None,
        '2025-08/EverValueCoin_exp.sol': None, '2026-01/PRXVT_exp.sol': None, '2026-05/AROS_exp.sol': None, '2026-05/SQTokenStaking_exp.sol': None}
log = [json.loads(l) for l in open(V + '/_fetch_log.jsonl')]
keys = collections.defaultdict(list)
for x in log:
    if x['status'].startswith('ok') and x['exploit'] in SEAL: keys[x['exploit']].append(x['key'])
def victim_fns(k):
    files = glob.glob(V + '/' + k + '/**/*.sol', recursive=True)
    for q in glob.glob(V + '/*/_meta.json'):
        if json.load(open(q)).get('role', '').endswith(k.split('_', 1)[1]): files += glob.glob(os.path.dirname(q) + '/**/*.sol', recursive=True)
    out = []; fh = set()
    for p in files:
        if re.search(r'/(@openzeppelin|openzeppelin|lib|node_modules|interfaces?)/', p): continue
        s = open(p, errors='ignore').read(); fh.add(hashlib.sha256(s.encode()).hexdigest())
        for m in re.finditer(r'\bfunction\s+(\w+)[^{;]*\{', s):
            i = m.end(); d = 1
            while i < len(s) and d: d += {'{': 1, '}': -1}.get(s[i], 0); i += 1
            out.append((m.group(1), s[m.start():i]))
    return out, fh
# pools
M = [json.loads(l) for l in gzip.open('u1/U1_MANIFEST.jsonl.gz', 'rt')]
textset = {nb(u['text']) for u in M if u['split'] == 'train'}
for l in gzip.open('cloud_train/bundle_pairllm/pairs.jsonl.gz', 'rt'):
    p = json.loads(l)
    if p['split'] in ('train', 'val'): textset.add(nb(p['vuln'])); textset.add(nb(p['fixed']))
hashes = set()
for l in gzip.open('external_benchmarks/unified_corpus_v9/MANIFEST.jsonl.gz', 'rt'):
    r = json.loads(l); hashes.add(r['content_sha256'])
    rs = r.get('raw_sha256'); hashes.update(json.loads(rs.replace("'", '"')) if isinstance(rs, str) and rs.startswith('[') else (rs or []))
dapt = [norm(json.loads(l)['text']) for l in gzip.open('cloud_train/kaggle_dapt/dataset/dapt_corpus.jsonl.gz', 'rt')]
res = {}
for ex, ent in SEAL.items():
    fns = []; fh = set()
    for k in keys.get(ex, []):
        a, b = victim_fns(k); fns += a; fh |= b
    if not fns: res[ex] = dict(error='no source'); continue
    seen = sum(nb(t) in textset for _, t in fns) / len(fns)
    big = [(n, norm(t)) for n, t in fns if len(norm(t)) >= 200]
    dhits = collections.Counter(); drop_idx = set()
    for n, t in big:
        for j, d in enumerate(dapt):
            if t in d: dhits[n] += 1; drop_idx.add(j)
    ent_hit = bool(ent and dhits.get(ent))
    hs = bool(fh & hashes)
    res[ex] = dict(entry=ent, n_fns=len(fns), body_seen=round(seen, 3), dapt_fn_hits=len(dhits), dapt_files=len(drop_idx), entry_in_dapt=ent_hit,
                   hash_seen=hs, strict_clean=(seen < 0.5 and not ent_hit and not hs), dapt_drop_idx=sorted(drop_idx))
json.dump(res, open('u1/dhl_seal_dedup.json', 'w'), indent=1)
for ex, r in res.items(): print(ex.split('/')[1][:28].ljust(28), {k: v for k, v in r.items() if k != 'dapt_drop_idx'})
print('strict-clean', sum(r.get('strict_clean', False) for r in res.values()), '/', len(res), '| DAPT files to drop', len(set(i for r in res.values() for i in r.get('dapt_drop_idx', []))))
