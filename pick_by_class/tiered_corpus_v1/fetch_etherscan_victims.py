#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fetch verified source for exploit-victim addresses (from DeFi incident trackers) via the
Etherscan V2 multichain API, map root-cause -> CL10, and emit a provenance+hash manifest of
clone-proof GOLD-ONCHAIN candidates. Post-2023 victims are disjoint from the pre-2023 train, so
these add holdout-eligible gold without clone-leakage.

Input victim list (--victims): JSONL or CSV with fields:
  chainid (int, e.g. 1 eth / 56 bsc / 137 polygon / 42161 arb / 8453 base / 10 op),
  address (0x...), root_cause (free text), date (YYYY-MM), source (tracker name).
Needs ETHERSCAN_API_KEY in the environment (V2 unified key works across chains).
Metadata-only manifest; source saved to --outdir (provenance+hash, not committed).
Run: ETHERSCAN_API_KEY=... python3 -I fetch_etherscan_victims.py --victims v.jsonl --outdir /tmp/vsrc
"""
import os, re, csv, json, time, hashlib, argparse, urllib.request, urllib.parse

API = 'https://api.etherscan.io/v2/api'
TC = 'pick_by_class/tiered_corpus_v1/'
# root-cause text -> CL10 (extend as trackers use new wording)
def to_cl10(rc):
    s = (rc or '').lower()
    if 'reentr' in s: return 'Reentrancy'
    if 'access' in s or 'privileg' in s or 'authoriz' in s or 'owner' in s or 'unprotected' in s: return 'AccessControl'
    if 'delegatecall' in s or 'call to unknown' in s or 'arbitrary call' in s or 'proxy' in s: return 'CallToUnknown'
    if 'gas' in s and ('limit' in s or 'loop' in s or 'out of gas' in s): return 'DoSGas'
    if 'denial' in s or 'dos' in s: return 'DoS'
    if 'unchecked' in s and 'call' in s: return 'UncheckedCall'
    if 'unused return' in s: return 'UnusedReturn'
    if 'overflow' in s or 'underflow' in s: return 'IntegerOU'
    if 'timestamp' in s or 'time manip' in s: return 'Timestamp'
    if 'front' in s or 'ordering' in s or 'tod' in s: return 'TOD'
    return None  # oracle/logic/flashloan/etc -> not CL10

def absh(s):
    s = re.sub(r'/\*.*?\*/', '', s, flags=re.S); s = re.sub(r'//[^\n]*', '', s)
    return hashlib.sha256(re.sub(r'\s+', ' ', s).strip().lower().encode()).hexdigest()

def flatten_source(sc):
    """Etherscan SourceCode: flat string, or {{...}} standard-json multi-file."""
    if not sc: return ''
    if sc.startswith('{'):
        body = sc[1:-1] if sc.startswith('{{') else sc
        try:
            j = json.loads(body)
            srcs = j.get('sources', j)
            return '\n'.join(v.get('content', '') for v in srcs.values() if isinstance(v, dict))
        except Exception:
            return sc
    return sc

def fetch(chainid, address, key):
    q = urllib.parse.urlencode({'chainid': chainid, 'module': 'contract',
                                'action': 'getsourcecode', 'address': address, 'apikey': key})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(f'{API}?{q}', timeout=30) as r:
                d = json.loads(r.read().decode('utf-8', 'replace'))
            if str(d.get('status')) == '1' and d.get('result'):
                res = d['result'][0]
                return flatten_source(res.get('SourceCode', '')), res.get('ContractName', ''), res.get('CompilerVersion', '')
            msg = (str(d.get('result', '')) + ' ' + str(d.get('message', ''))).lower()
            if any(k in msg for k in ('api key', 'rate limit', 'max rate', 'invalid key')):
                time.sleep(1.5 * (attempt + 1)); continue  # key/rate error -> retry, don't mislabel
            return '', '', ''  # genuine "source code not verified"
        except Exception:
            time.sleep(1.5 * (attempt + 1))
    return None, None, None  # fetch error

def load_victims(path):
    if path.endswith('.jsonl'):
        return [json.loads(l) for l in open(path)]
    return list(csv.DictReader(open(path)))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--victims', required=True); ap.add_argument('--outdir', required=True)
    ap.add_argument('--out', default=TC + 'ENRICH_onchain_victims_manifest.jsonl')
    ap.add_argument('--limit', type=int, default=0)
    a = ap.parse_args()
    key = os.environ.get('ETHERSCAN_API_KEY')
    if not key: raise SystemExit('ETHERSCAN_API_KEY not set')
    os.makedirs(a.outdir, exist_ok=True)
    done = set()
    if os.path.exists(a.out):
        for l in open(a.out):
            try: done.add(json.loads(l)['address'].lower())
            except Exception: pass
    vics = load_victims(a.victims)
    if a.limit: vics = vics[:a.limit]
    w = open(a.out, 'a'); n = ok = 0
    for v in vics:
        addr = str(v.get('address', '')).lower(); cid = int(v.get('chainid', 1))
        if not addr.startswith('0x') or addr in done: continue
        cl = to_cl10(v.get('root_cause', ''))
        src, name, compiler = fetch(cid, addr, key)
        time.sleep(0.25)  # ~4 req/s (Etherscan free tier is 5/s)
        n += 1
        status = 'fetch_error' if src is None else ('verified' if src else 'not_verified')
        sha = abshash = ''
        if src:
            ok += 1
            sha = hashlib.sha256(src.encode('utf-8', 'replace')).hexdigest(); abshash = absh(src)
            open(os.path.join(a.outdir, f'{cid}_{addr}.sol'), 'w', encoding='utf-8').write(src)
        w.write(json.dumps({'uid': f'onchain:{cid}:{addr}', 'source': 'onchain_tracker',
            'tracker': v.get('source', ''), 'cl10': cl, 'label': 'VULN', 'tier': 'GOLD-ONCHAIN',
            'address': addr, 'chainid': cid, 'date': v.get('date', ''), 'root_cause': v.get('root_cause', ''),
            'contract_name': name, 'compiler': compiler, 'status': status,
            'src_sha256': sha, 'abstract_sha256': abshash, 'family': f'onchain:{addr[:18]}',
            'label_basis': 'on-chain-confirmed exploit victim (post-2023 => clone-free vs train)',
            'redistribute_source': False, 'split': 'quarantine',
            'gates_before_use': ['dedup_vs_train', 'dedup_vs_protected_holdout', 'confirm_root_cause->CL10']},
            ensure_ascii=False) + '\n'); w.flush()
        print(f'{cid}_{addr} {cl} -> {status}' + (f' ({name})' if name else ''), flush=True)
    w.close()
    print(f'\nfetched {n} | verified-source {ok} -> {a.out}', flush=True)

if __name__ == '__main__':
    main()
