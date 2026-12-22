#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generic adjudication-queue builder from one calibrated SmartBugs-wild (tool, rule).
Collapses duplicate groups, drops CGT-labelled contracts, ranks by how many OTHER tools flag the
same DASP category, attaches the calibrated precision. Addresses only (no source). Train/val gold
only: these contracts are in SmartBugs-wild, so to use any in VAL remove their family from train.
Usage: python3 -I build_rule_queue.py --tool slither --rule controlled-delegatecall --cl10 CallToUnknown
       --dasp access_control --ppv-cons 0.69 --ppv 1.0 --name ctu_delegatecall --rubric "..."
"""
import json, argparse
M = '/home/user/ext_raw/sb_results/metadata/'; TC = 'pick_by_class/tiered_corpus_v1/'
ap = argparse.ArgumentParser()
for k in ('tool', 'rule', 'cl10', 'dasp', 'name', 'rubric'): ap.add_argument('--' + k, required=True)
ap.add_argument('--ppv-cons', type=float, required=True); ap.add_argument('--ppv', type=float, required=True)
a = ap.parse_args()
wild = {k.lower(): v for k, v in json.load(open(M + 'results_wild.json')).items()}
dups = {k.lower(): [x.lower() for x in v] for k, v in json.load(open(M + 'duplicates.json')).items()}
cgt = {json.loads(l).get('addr', '').lower() for l in open(TC + 'GOLD_cgt_manifest.jsonl')}
seen, rows = set(), []
for addr, v in wild.items():
    T = v['tools']; hits = T.get(a.tool, {}).get('vulnerabilities', {}).get(a.rule, 0)
    if not hits: continue
    grp = sorted(set(dups.get(addr, [addr])) | {addr}); rep = grp[0]
    if rep in seen: continue
    seen.update(grp)
    if any(g in cgt for g in grp): continue
    others = sorted(t for t in T if t != a.tool and T[t].get('categories', {}).get(a.dasp, 0) > 0)
    rows.append({'uid': f'{a.name}:{rep}', 'address': rep, 'chainid': 1, 'cl10': a.cl10,
                 'trigger': f'{a.tool}:{a.rule}', 'hits': hits, 'other_tools_same_dasp': others,
                 'dup_group_size': len(grp), 'ppv_point@5': a.ppv, 'ppv_conservative@5': a.ppv_cons,
                 'tier': 'CANDIDATE', 'split': 'train/val only (in SmartBugs-wild; family-disjoint if val)',
                 'rubric': a.rubric})
rows.sort(key=lambda r: (-len(r['other_tools_same_dasp']), -r['hits']))
for i, r in enumerate(rows, 1): r['priority'] = i
with open(TC + f'ADJUDICATE_{a.name}_queue.jsonl', 'w') as w:
    for r in rows: w.write(json.dumps(r, ensure_ascii=False) + '\n')
with open(TC + f'VICTIMS_{a.name}_for_fetch.jsonl', 'w') as w:
    for r in rows: w.write(json.dumps({'chainid': 1, 'address': r['address'], 'root_cause': a.cl10, 'date': '', 'source': r['trigger']}) + '\n')
print(f'{a.name}: {len(rows)} families | expected real {int(len(rows)*a.ppv_cons)}-{int(len(rows)*a.ppv)}')
