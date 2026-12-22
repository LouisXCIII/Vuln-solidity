#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build the AccessControl (SWC-115 tx.origin auth) adjudication queue from SmartBugs-wild.
smartcheck's only access_control rule is SOLIDITY_TX_ORIGIN; calibrated conservative PPV ~0.59 on
the CGT overlap (RESEARCH_weak_label_calibration.md). Collapse duplicate groups, drop contracts
already labelled by CGT, rank by other tools' AC agreement. Output = addresses only (no source);
also emits a victim-list file usable by fetch_etherscan_victims.py to materialize source.
These contracts sit in SmartBugs-wild (already in train) -> TRAIN gold, not holdout.
"""
import json
M = '/home/user/ext_raw/sb_results/metadata/'
TC = 'pick_by_class/tiered_corpus_v1/'
wild = {k.lower(): v for k, v in json.load(open(M + 'results_wild.json')).items()}
dups = {k.lower(): [x.lower() for x in v] for k, v in json.load(open(M + 'duplicates.json')).items()}
cgt = {json.loads(l).get('addr', '').lower() for l in open(TC + 'GOLD_cgt_manifest.jsonl')}
seen, rows = set(), []
for a, v in wild.items():
    T = v['tools']
    n_tx = T.get('smartcheck', {}).get('vulnerabilities', {}).get('SOLIDITY_TX_ORIGIN', 0)
    if not n_tx: continue
    grp = sorted(set(dups.get(a, [a])) | {a})
    rep = grp[0]
    if rep in seen: continue
    seen.update(grp)
    if any(g in cgt for g in grp): continue  # already gold-labelled
    others = sorted(t for t in T if t != 'smartcheck' and T[t].get('categories', {}).get('access_control', 0) > 0)
    rows.append({'uid': f'acq:{rep}', 'address': rep, 'chainid': 1, 'cl10': 'AccessControl',
                 'subtype': 'SWC-115 tx.origin authorization', 'txorigin_hits': n_tx,
                 'other_ac_tools': others, 'dup_group_size': len(grp), 'prior_ppv_conservative': 0.59,
                 'tier': 'CANDIDATE', 'split': 'train_only(in SmartBugs-wild)',
                 'rubric': 'VULN if tx.origin authorizes a privileged/state-changing action '
                           '(owner/admin check, withdraw, transfer, ownership change); SAFE if only '
                           'tx.origin==msg.sender EOA check, logging, or non-privileged use'})
rows.sort(key=lambda r: (-len(r['other_ac_tools']), -r['txorigin_hits']))
for i, r in enumerate(rows, 1): r['priority'] = i
with open(TC + 'ADJUDICATE_ac_txorigin_queue.jsonl', 'w') as w:
    for r in rows: w.write(json.dumps(r, ensure_ascii=False) + '\n')
with open(TC + 'VICTIMS_ac_txorigin_for_fetch.jsonl', 'w') as w:
    for r in rows:
        w.write(json.dumps({'chainid': 1, 'address': r['address'], 'root_cause': 'access control (tx.origin)',
                            'date': '', 'source': 'smartbugs_wild_smartcheck'}) + '\n')
import collections
print('queue (unique families, CGT-labelled removed):', len(rows))
print('by #other AC tools agreeing:', dict(collections.Counter(len(r['other_ac_tools']) for r in rows)))
print('dup-collapsed contracts covered:', sum(r['dup_group_size'] for r in rows))
print('expected real VULN @0.59:', round(len(rows) * 0.59))
