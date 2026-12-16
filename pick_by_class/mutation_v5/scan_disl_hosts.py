"""scan_disl_hosts.py (2026-12-16) - mutation v5 host scan over DISL decomposed (ASSERT-KTH/DISL, MIT, 18 parquet parts x 30k files).

Per part (resumable): download -> every source file: skip files whose norm sha1 / BS.norm_hash / raw sha256 or contract address is in the
sealed hash lists (v1, contest, v2) -> functions: skip protected (release_v2 exact / abstract hashes) and exact duplicates seen earlier in
this scan -> hosts_v5.classify -> host rows to disl_hosts/part.N.jsonl.gz, host-contract sources to disl_hosts/src/<sha1>.sol -> delete the
downloaded parquet (user-approved). Near-dup vs D3 holdout and seal re-checks are done afterwards by the formal session on host contracts.
  python3 -I pick_by_class/mutation_v5/scan_disl_hosts.py [--parts 0-17] [--workers 8]
Row: {part, addr, contract_name, compiler, era, src_sha1, fn, ls, le, ops, exact_hash, abstract_hash, n_tok}
"""
import os, sys, re, json, gzip, glob, hashlib, argparse, collections, multiprocessing as mp
HERE = os.path.dirname(os.path.abspath(__file__)); D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
for p in (D + '/pick_by_class/release_weak_v1', D + '/pick_by_class/formal_check_mutation_v2', D + '/pick_by_class/release_v2_2026-12-16', D + '/pick_by_class/agent_labels_v1', D, HERE):
    sys.path.insert(0, p)
_argv = sys.argv; sys.argv = [sys.argv[0]]
import check_external_pool as C
sys.argv = _argv
OUT = os.path.join(HERE, 'disl_hosts'); TMP = D + '/external_benchmarks/disl/_tmp'
G = {}


def _init():
    import topup_from_pool as T, build_release_v2 as RV2, build_sealed_test as BS, hosts_v5 as H
    G.update(T=T, BS=BS, H=H, SN=T.sealed_norm()); G['PX'], G['PA'] = RV2.protected_hashes()


def scan(row):
    src = row['source_code'] or ''; BP = C.BP; T = G['T']; why = collections.Counter(); out = []
    if (row['contract_address'] or '').lower() in G['SN'] or T.norm_sha(src) in G['SN'] or G['BS'].norm_hash(src).lower() in G['SN'] \
            or hashlib.sha256(src.encode('utf-8', 'ignore')).hexdigest() in G['SN']:
        why['sealed_file'] += 1; return out, why
    m = re.search(r'pragma\s+solidity[^;]*?(\d+\.\d+)', src); era = m.group(1) if m else '?'
    try: fs = [f for f in BP.functions(src) if f.get('kind') == 'function']
    except Exception: why['parse_fail'] += 1; return out, why
    for f in fs:
        code = BP.func_text(src, f); ops = G['H'].classify(code)
        if not ops: continue
        xh = BP.exact_hash(code); nt = len(BP.toks(code)); ah = BP.abstract_hash(code) if nt >= 40 else ''
        if xh in G['PX'] or (ah and ah in G['PA']): why['protected_fn'] += 1; continue
        out.append(dict(addr=row['contract_address'], contract_name=row['contract_name'], compiler=row['compiler_version'], era=era,
                        src_sha1=hashlib.sha1(src.encode('utf-8', 'ignore')).hexdigest(), fn=f['name'], ls=f['ls'], le=f['le'], ops=ops,
                        exact_hash=xh, abstract_hash=ah, n_tok=nt, _src=src))
    return out, why


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--parts', default='0-17'); ap.add_argument('--workers', type=int, default=8)
    a = ap.parse_args(); lo, hi = map(int, a.parts.split('-')); os.makedirs(OUT + '/src', exist_ok=True)
    seen = set()
    for p in sorted(glob.glob(OUT + '/part.*.jsonl.gz')):
        for l in gzip.open(p, 'rt'): seen.add(json.loads(l)['exact_hash'])
    from huggingface_hub import hf_hub_download
    import pyarrow.parquet as pq
    for n in range(lo, hi + 1):
        dst = os.path.join(OUT, 'part.%d.jsonl.gz' % n)
        if os.path.exists(dst): continue
        pf = hf_hub_download('ASSERT-KTH/DISL', 'data/decomposed/part.%d.parquet' % n, repo_type='dataset', local_dir=TMP)
        rows = pq.read_table(pf, columns=['contract_name', 'contract_address', 'source_code', 'compiler_version']).to_pylist()
        why = collections.Counter(); ops = collections.Counter(); kept = []
        with mp.Pool(a.workers, initializer=_init, maxtasksperchild=500) as pool:
            for out, w in pool.imap_unordered(scan, rows, chunksize=20):
                why.update(w)
                for r in out:
                    if r['exact_hash'] in seen: why['dup_fn'] += 1; continue
                    seen.add(r['exact_hash']); kept.append(r); ops.update(r['ops'])
        with gzip.open(dst + '.tmp', 'wt') as fo:
            for r in kept:
                sp = os.path.join(OUT, 'src', r['src_sha1'] + '.sol')
                if not os.path.exists(sp): open(sp, 'w', encoding='utf-8', errors='surrogateescape').write(r['_src'])
                r.pop('_src'); r['part'] = n; fo.write(json.dumps(r) + '\n')
        os.replace(dst + '.tmp', dst); os.remove(pf)
        print('part', n, 'files', len(rows), 'hosts', len(kept), dict(ops), 'skipped', dict(why), flush=True)


if __name__ == '__main__':
    main()
