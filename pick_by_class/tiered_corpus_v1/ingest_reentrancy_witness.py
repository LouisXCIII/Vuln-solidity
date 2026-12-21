#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Ingest Reentrancy GOLD from verified datasets into a provenance+hash manifest. Cloud runs the
ScBench portion (already local, MIT, label = on-chain/human-verified). The same ingester handles
the other reentrancy sets (RSD 143, Aggregated 432, SCRUBD) once the local agent fetches them --
pass --srcdir + --labels. Metadata only (abstract hash for dedup), no source committed.

ScBench: `Empirical Evaluation of Security Analyzers/Tools_Labels/Reentrancy_labels.csv`
(contract_address col holds `Reentrancy*<label>*<addr>.sol`, `label` col = 1 vuln / 0 safe),
source in `.../Solidity/<that filename>`.
Run: python3 -I ingest_reentrancy_witness.py --scbench
"""
import os, re, csv, json, hashlib, argparse

TC = 'pick_by_class/tiered_corpus_v1/'
SCBENCH = '/home/user/ext_raw/scbench/Empirical Evaluation of Security Analyzers'

def absh(src):
    s = re.sub(r'/\*.*?\*/', '', src, flags=re.S); s = re.sub(r'//[^\n]*', '', s)
    return hashlib.sha256(re.sub(r'\s+', ' ', s).strip().lower().encode()).hexdigest()

def ingest_scbench(out):
    lab = os.path.join(SCBENCH, 'Tools_Labels/Reentrancy_labels.csv')
    soldir = os.path.join(SCBENCH, 'Solidity')
    n = pos = neg = 0
    for r in csv.DictReader(open(lab)):
        fn = r['contract_address']            # e.g. Reentrancy*1*0xabc.sol
        label = r['label'].strip()
        m = re.search(r'(0x[0-9a-fA-F]{40})', fn)
        addr = m.group(1).lower() if m else ''
        p = os.path.join(soldir, fn)
        if not os.path.isfile(p):
            continue
        src = open(p, encoding='utf-8', errors='replace').read()
        vuln = (label == '1')
        n += 1; pos += int(vuln); neg += int(not vuln)
        out.write(json.dumps({
            'uid': f'scbench-reen:{addr}', 'source': 'scbench', 'cl10': 'Reentrancy',
            'address': addr, 'label': 'VULN' if vuln else 'SAFE',
            'tier': 'GOLD-ONCHAIN' if vuln else 'GOLD-VERIFIED-SAFE',
            'label_basis': 'ScBench human/on-chain-verified reentrancy label (653-contract study)',
            'license': 'MIT', 'redistribute_source': False,
            'src_sha256': hashlib.sha256(src.encode('utf-8', 'replace')).hexdigest(),
            'abstract_sha256': absh(src), 'family': 'scbench:' + addr[:18],
            'split': 'quarantine',
            'gates_before_use': ['dedup_vs_existing_reentrancy_257', 'dedup_vs_protected_holdout',
                                 'abstract_hash_clone_closure']}, ensure_ascii=False) + '\n')
    return n, pos, neg

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--scbench', action='store_true')
    ap.add_argument('--out', default=TC + 'ENRICH_reentrancy_scbench_manifest.jsonl')
    a = ap.parse_args()
    with open(a.out, 'w') as out:
        if a.scbench:
            n, pos, neg = ingest_scbench(out)
            print(f'scbench reentrancy: {n} rows ({pos} VULN GOLD-ONCHAIN / {neg} SAFE) -> {a.out}')

if __name__ == '__main__':
    main()
