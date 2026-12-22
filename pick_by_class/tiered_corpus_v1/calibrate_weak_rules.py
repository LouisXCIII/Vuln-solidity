#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Rule-level weak-label calibration: per (tool, rule) x CL10 class on the CGT x SmartBugs-wild
overlap (clone-burned, not holdout). Category-level aggregation mixes precise rules with benign ones
(e.g. slither reentrancy-eth vs reentrancy-benign); this splits them. Conservative PPV@5% uses the
upper-95% Wilson FPR. Writes CALIBRATION_weak_rules.json."""
import json, math, collections, csv
TC = 'pick_by_class/tiered_corpus_v1/'
M = '/home/user/ext_raw/sb_results/metadata/'
DASP2CL = {'reentrancy': 'Reentrancy', 'access_control': 'AccessControl', 'arithmetic': 'IntegerOU',
           'denial_service': 'DoS', 'unchecked_low_calls': 'UnusedReturn', 'front_running': 'TOD',
           'time_manipulation': 'Timestamp'}
def wilson_hi(k, n, z=1.96):
    if n == 0: return 1.0
    p = k / n; d = 1 + z*z/n; c = (p + z*z/(2*n))/d; h = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))/d
    return min(1.0, c + h)
def ppv(t, f, pi=0.05):
    den = t*pi + f*(1-pi); return t*pi/den if den else 0.0
# rule -> DASP category from the official mapping
rule2dasp = {}
for r in csv.DictReader(open(M + 'vulnerabilities_mapping.csv')):
    for d in DASP2CL:
        if (r.get(d) or '').strip().upper() == 'TRUE':
            rule2dasp[(r['Tools'].strip().lower(), r['Vulnerability name'].strip())] = d
gold = collections.defaultdict(dict)
for l in open(TC + 'GOLD_cgt_manifest.jsonl'):
    r = json.loads(l); a = (r.get('addr') or '').lower(); cl = r.get('cl10')
    if a and cl in DASP2CL.values():
        gold[a][cl] = gold[a].get(cl, False) or str(r.get('label')) == 'VULN'
wild = {k.lower(): v for k, v in json.load(open(M + 'results_wild.json')).items()}
ov = [a for a in gold if a in wild]
out = {}
for d, cl in DASP2CL.items():
    pts = [(a, gold[a][cl]) for a in ov if cl in gold[a]]
    P = sum(y for _, y in pts); N = len(pts) - P
    if not P or not N: continue
    rules = sorted({(t, v) for a, _ in pts for t, tv in wild[a]['tools'].items()
                    for v in tv.get('vulnerabilities', {}) if rule2dasp.get((t, v)) == d})
    res = []
    for t, v in rules:
        hit = lambda a: wild[a]['tools'].get(t, {}).get('vulnerabilities', {}).get(v, 0) > 0
        tp = sum(1 for a, y in pts if y and hit(a)); fp = sum(1 for a, y in pts if not y and hit(a))
        if tp + fp < 3: continue
        tpr, fpr = tp/P, fp/N
        res.append({'tool': t, 'rule': v, 'tp': tp, 'fp': fp, 'tpr': round(tpr, 3), 'fpr': round(fpr, 3),
                    'ppv@5': round(ppv(tpr, fpr), 3), 'ppv_cons@5': round(ppv(tpr, wilson_hi(fp, N)), 3)})
    res.sort(key=lambda r: -r['ppv_cons@5'])
    out[cl] = {'pos': P, 'neg': N, 'rules': res}
    print(f'\n{cl}: pos={P} neg={N}')
    for r in res[:8]:
        print(f"  {r['tool']:10} {r['rule'][:38]:38} TP{r['tp']:>4} FP{r['fp']:>4} PPV@5 {r['ppv@5']:.2f} cons {r['ppv_cons@5']:.2f}")
json.dump(out, open(TC + 'CALIBRATION_weak_rules.json', 'w'), indent=1)
