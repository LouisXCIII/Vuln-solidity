#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Directly calibrate the ScrawlD weak rows in train (5-tool majority vote) against CGT, per
(cl10, ScrawlD raw_label). Universe = ScrawlD contracts (ext_raw/scrawld) that are also CGT-labelled:
a ScrawlD contract with no row for a class counts as ScrawlD-negative for it. These contracts are in
train via ScrawlD -> clone-burned, not holdout -> no holdout leak. Conservative PPV@5% uses the
upper-95% Wilson FPR."""
import json, glob, os, re, math, collections
TC = 'pick_by_class/tiered_corpus_v1/'
def whi(k, n, z=1.96):
    if not n: return 1.0
    p = k/n; d = 1+z*z/n; c = (p+z*z/(2*n))/d; h = z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d; return min(1, c+h)
def ppv(t, f, pi=.05):
    d = t*pi+f*(1-pi); return t*pi/d if d else 0
A = lambda s: (re.search(r'0x[0-9a-fA-F]{40}', s or '') or [None])[0]
universe = {A(os.path.basename(p)).lower() for p in glob.glob('/home/user/ext_raw/scrawld/**/*.sol', recursive=True) if A(os.path.basename(p))}
lab = collections.defaultdict(set)   # addr -> {(cl10, raw)}
for l in open(TC + 'SILVER_scrawld_manifest.jsonl'):
    r = json.loads(l); a = A(r.get('address'))
    if a: lab[a.lower()].add((r['cl10'], r.get('raw_label')))
gold = collections.defaultdict(dict)
for l in open(TC + 'GOLD_cgt_manifest.jsonl'):
    r = json.loads(l); a = (r.get('addr') or '').lower(); cl = r.get('cl10')
    cl = {'UnusedReturn': 'UncheckedCall'}.get(cl, cl)   # CGT buckets SWC-104 as UnusedReturn
    if a: gold[a][cl] = gold[a].get(cl, False) or str(r.get('label')) == 'VULN'
ov = [a for a in universe if a in gold]
print(f'ScrawlD universe {len(universe)} | CGT-labelled overlap {len(ov)}')
out = {}
for cl in sorted({c for s in lab.values() for c, _ in s}):
    pts = [(a, gold[a][cl]) for a in ov if cl in gold[a]]
    P = sum(y for _, y in pts); N = len(pts)-P
    if not P or not N: print(f'{cl}: pos={P} neg={N} not calibratable'); continue
    for raw in sorted({r for s in lab.values() for c, r in s if c == cl}):
        tp = sum(1 for a, y in pts if y and (cl, raw) in lab[a]); fp = sum(1 for a, y in pts if not y and (cl, raw) in lab[a])
        t, f = tp/P, fp/N
        out[f'{cl}|{raw}'] = dict(pos=P, neg=N, tp=tp, fp=fp, tpr=round(t, 3), fpr=round(f, 3),
                                  ppv5=round(ppv(t, f), 3), cons5=round(ppv(t, whi(fp, N)), 3))
        print(f'{cl:13} raw={raw:10} pos={P:4} neg={N:4} TP={tp:4} FP={fp:4} TPR={t:.2f} FPR={f:.2f} PPV@5={ppv(t,f):.2f} cons={ppv(t,whi(fp,N)):.2f}')
json.dump(out, open(TC + 'CALIBRATION_scrawld.json', 'w'), indent=1)
