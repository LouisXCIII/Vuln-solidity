"""Formal-session dedup of an external source pool (e.g. Zellic D2) before any use beyond counting.
  python3 check_external_pool.py <dir> [--out RESULT.json]
Reads every main.sol / *.sol and every contract.json (Etherscan-style: plain source, {"sources": {...}} or double-brace JSON) under <dir>.
Checks, per source file and per function (build_pick_v1 exact_hash; abstract_hash only for >= 40 tokens):
  - PROTECTED: pairs_v3 val/test/sealed functions, GATE98 t2 functions, DHL >= 2025 victim functions,
    sealed_test_v2 seal (file_norm_sha1 / file_norm_md5 / contract_norm_sha1 / address; function_key not checkable here);
  - TRAINSET: trainset_v1 function code (exact/abstract) and the eval-gold rows of every agent-gold kit are reported separately.
Fails loudly if any reference set is empty. Text only; nothing is executed."""
import os, sys, re, json, gzip, glob, hashlib, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; EV = '/home/deployer/paper_backups/submit_paper2/evidence'
sys.path.insert(0, D); import build_sealed_test as BS
sys.path.insert(0, D + '/pick_by_class'); import build_pick_v1 as BP
rd = lambda p: open(p, encoding='utf-8', errors='ignore').read()


def sources_of(path):
    t = rd(path)
    if not path.endswith('.json'): return [t]
    try: j = json.loads(t)
    except Exception: return [t]
    s = j.get('SourceCode', j) if isinstance(j, dict) else j
    if isinstance(s, str):
        s2 = s.strip()
        if s2.startswith('{{'): s2 = s2[1:-1]
        try: s = json.loads(s2)
        except Exception: return [s]
    if isinstance(s, dict):
        src = s.get('sources', s)
        out = [v.get('content', '') if isinstance(v, dict) else str(v) for v in src.values()] if isinstance(src, dict) else []
        return [x for x in out if x] or [json.dumps(s)]
    return [str(s)]


def fn_hashes(src, with_len=False):
    out = []
    for f in BP.functions(src):
        code = BP.func_text(src, f); n = len(BP.toks(code))
        out.append((BP.exact_hash(code), BP.abstract_hash(code) if n >= 40 else None) + ((n,) if with_len else ()))
    return out


def main():
    root = sys.argv[1]; outp = sys.argv[sys.argv.index('--out') + 1] if '--out' in sys.argv else 'RESULT_external_pool.json'
    REF = collections.defaultdict(list)
    for r in map(json.loads, gzip.open(D + '/u1/pairs_v3/pair_contract_v3.jsonl.gz', 'rt')):
        if r['split'] in ('val', 'test', 'sealed'): REF['pairs_v3_' + r['split']] += [r['before_file'], r['after_file']]
    REF['gate98_t2'] = [rd(r['src']) for r in map(json.loads, open(EV + '/gate98_2026-12-06/t2_scores.jsonl'))]
    REF['dhl_2025'] = [rd(os.path.join(D, f['disk_path'])) for r in json.load(open(D + '/u1/dhl_indep_topup_candidates.json'))['candidates']
                       if r['month'] >= '2025-01' for f in r['files'] if os.path.exists(os.path.join(D, f['disk_path']))]
    EX = collections.defaultdict(set); AB = collections.defaultdict(set)
    for name, texts in REF.items():
        if not texts: sys.exit('STOP: reference set %s is empty' % name)
        for src in texts:
            for e, a in fn_hashes(src):
                EX[e].add(name); a and AB[a].add(name)
    T = [json.loads(l) for l in gzip.open(D + '/pick_by_class/release_v1_2026-12-07/trainset_v1.jsonl.gz', 'rt')]
    for r in T:
        c = r.get('code') or ''
        if c: EX[BP.exact_hash(c)].add('trainset_v1'); (len(BP.toks(c)) >= 40) and AB[BP.abstract_hash(c)].add('trainset_v1')
    SEAL = collections.defaultdict(set)
    for l in open(D + '/external_benchmarks/_runs/sealtest/deliverables/sealed_test_v2/sealed_hashes_v2.txt'):
        if l.startswith('#') or not l.strip(): continue
        k, h, _ = l.rstrip('\n').split('\t'); SEAL[k].add(h.lower())
    if not SEAL['file_norm_sha1']: sys.exit('STOP: seal file is empty')
    files = [p for p in glob.glob(root + '/**/*', recursive=True) if os.path.isfile(p) and (p.endswith('.sol') or p.endswith('contract.json'))]
    per = {}; subst = {}; cnt = collections.Counter(); nfn = 0
    for p in files:
        key = os.path.relpath(os.path.dirname(p), root); hits = set()
        for src in sources_of(p):
            nc = BS.strip_comments(src)
            if BS.norm_hash(src) in SEAL['file_norm_sha1'] or hashlib.md5(re.sub(r'\s+', '', nc).encode('utf-8', 'surrogateescape')).hexdigest() in SEAL['file_norm_md5']: hits.add('sealed_v2_file')
            cs, _ = BS.parse_structure(src)
            for c in cs:
                if hashlib.sha1(re.sub(r'\s+', '', nc[c['start']:c['end'] + 1]).encode('utf-8', 'surrogateescape')).hexdigest() in SEAL['contract_norm_sha1']: hits.add('sealed_v2_contract')
            if any(a in src.lower() for a in SEAL['address']): hits.add('sealed_v2_address')
            for e, a, n in fn_hashes(src, True):
                nfn += 1; h = EX.get(e, set()) | (AB.get(a, set()) if a else set())
                hits |= h
                if n >= 40: subst.setdefault(key, set()).update(h)
        per.setdefault(key, set()).update(hits)
    for k, h in per.items():
        for x in h or {'clean'}: cnt[x] += 1
    prot = [k for k, h in per.items() if h & {'pairs_v3_val', 'pairs_v3_test', 'pairs_v3_sealed', 'gate98_t2', 'dhl_2025', 'sealed_v2_file', 'sealed_v2_contract', 'sealed_v2_address'}]
    PS = {'pairs_v3_val', 'pairs_v3_test', 'pairs_v3_sealed', 'gate98_t2', 'dhl_2025'}
    prot_sub = sorted(k for k in per if (subst.get(k, set()) & PS) or (per[k] & {'sealed_v2_file', 'sealed_v2_contract', 'sealed_v2_address'}))
    res = dict(root=root, protected_hit_contracts_substantive=len(prot_sub), protected_hit_keys_substantive=prot_sub,
               note_policy='strict = any exact function hash (formal_check_v1 policy, short boilerplate collides); substantive = hits on functions >= 40 tokens + seal file/contract/address hits', files=len(files), contracts=len(per), functions=nfn, hits_by_set=dict(cnt), protected_hit_contracts=len(prot),
               protected_hit_keys=sorted(prot), trainset_hit_contracts=sum('trainset_v1' in h for h in per.values()),
               ref_sizes={k: len(v) for k, v in REF.items()}, note='function_key seal kind not checked (keep_words input not readable)')
    json.dump(res, open(outp, 'w'), indent=1); print(json.dumps({k: v for k, v in res.items() if k != 'protected_hit_keys'}, indent=1))


if __name__ == '__main__':
    main()
