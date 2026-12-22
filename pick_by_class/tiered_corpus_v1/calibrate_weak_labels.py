#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Measure the precision of the weak-label sources that feed the train set, per tool x CL10 class.

Gold = CGT property labels (VULN / property-verified SAFE). Weak = SmartBugs-wild (ICSE'20) raw
tool outputs (metadata/results_wild.json, DASP categories) -- the tools behind the sbwild weak rows.
Join on contract address. The overlap contracts are CGT families that ALSO sit in SmartBugs-wild,
i.e. already clone-burned into train -> NOT holdout-eligible -> using them for calibration does not
leak the certification holdout. The SmartBugs-curated split (protected) is never read.

Reports per (class, rule): n_pos, n_neg, TPR, FPR with Wilson 95% CI, and PPV at realistic
prevalences (bench PPV is prevalence-inflated). Writes CALIBRATION_weak_labels.json.
Run: python3 -I calibrate_weak_labels.py
"""
import json, math, collections

TC = 'pick_by_class/tiered_corpus_v1/'
WILD = '/home/user/ext_raw/sb_results/metadata/results_wild.json'
CGT = TC + 'GOLD_cgt_manifest.jsonl'
DASP2CL = {'reentrancy': 'Reentrancy', 'access_control': 'AccessControl', 'arithmetic': 'IntegerOU',
           'denial_service': 'DoS', 'unchecked_low_calls': 'UnusedReturn', 'front_running': 'TOD',
           'time_manipulation': 'Timestamp'}
PREV = (0.10, 0.05, 0.02)

def wilson(k, n, z=1.96):
    if n == 0: return (0.0, 1.0)
    p = k / n; d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))

def ppv(tpr, fpr, pi):
    den = tpr * pi + fpr * (1 - pi)
    return tpr * pi / den if den > 0 else 0.0

def main():
    gold = collections.defaultdict(dict)   # addr -> {cl10: True(VULN)/False(SAFE)}
    for l in open(CGT):
        r = json.loads(l); a = (r.get('addr') or '').lower(); cl = r.get('cl10')
        if not a or cl not in set(DASP2CL.values()): continue
        v = str(r.get('label')) == 'VULN'
        gold[a][cl] = gold[a].get(cl, False) or v
    wild = json.load(open(WILD))
    wild = {k.lower(): v for k, v in wild.items()}
    overlap = [a for a in gold if a in wild]
    print(f'CGT addrs {len(gold)} | wild {len(wild)} | overlap {len(overlap)}')
    out = {}
    for cl in sorted(set(DASP2CL.values())):
        dasp = [d for d, c in DASP2CL.items() if c == cl][0]
        pts = [(a, gold[a][cl]) for a in overlap if cl in gold[a]]
        P = sum(1 for _, y in pts if y); N = len(pts) - P
        if P == 0 or N == 0:
            print(f'\n{cl}: pos={P} neg={N} -> not calibratable'); continue
        tools = sorted({t for a, _ in pts for t in wild[a]['tools']})
        def flag(a, t): return wild[a]['tools'].get(t, {}).get('categories', {}).get(dasp, 0) > 0
        rules = {t: (lambda a, t=t: flag(a, t)) for t in tools}
        for k in (2, 3):
            rules[f'>={k} tools'] = (lambda a, k=k: sum(flag(a, t) for t in tools) >= k)
        print(f'\n{cl} (DASP {dasp}): pos={P} neg={N}')
        print(f"  {'rule':14}{'TP':>4}{'FP':>5}{'TPR':>6}{'FPR':>6}{'FPR95hi':>8}" + ''.join(f'{"PPV@"+str(int(p*100))+"%":>9}' for p in PREV))
        res = {}
        for name, fn in rules.items():
            tp = sum(1 for a, y in pts if y and fn(a)); fp = sum(1 for a, y in pts if (not y) and fn(a))
            if tp + fp == 0: continue
            tpr, fpr = tp / P, fp / N; fhi = wilson(fp, N)[1]
            row = {'tp': tp, 'fp': fp, 'tpr': round(tpr, 3), 'fpr': round(fpr, 3), 'fpr_hi95': round(fhi, 3),
                   **{f'ppv@{int(p*100)}': round(ppv(tpr, fpr, p), 3) for p in PREV},
                   'ppv_conservative@5': round(ppv(tpr, fhi, 0.05), 3)}
            res[name] = row
            print(f'  {name:14}{tp:4}{fp:5}{tpr:6.2f}{fpr:6.2f}{fhi:8.2f}' + ''.join(f'{row["ppv@"+str(int(p*100))]:9.2f}' for p in PREV))
        out[cl] = {'pos': P, 'neg': N, 'rules': res}
    json.dump(out, open(TC + 'CALIBRATION_weak_labels.json', 'w'), indent=1)
    print('\nwrote', TC + 'CALIBRATION_weak_labels.json')

if __name__ == '__main__':
    main()
