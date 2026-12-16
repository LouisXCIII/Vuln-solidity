#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Evaluate RULE firing on the new GOLD (CGT) — first eval with VERIFIED NEGATIVES.
Per class, on CGT contracts where the property is manually verified present (VULN) vs
absent (SAFE): rule recall = fires class on VULN; FP-rate = fires class on SAFE;
precision = TP/(TP+FP). Model/signature columns need the local checkpoint (not here).
Run: python3 -I eval_rules_on_cgt.py [K_per_class_per_polarity]"""
import os,sys,csv,glob,signal,collections,random
sys.path.insert(0,'/home/user/Vuln-solidity')
import logging; logging.disable(logging.CRITICAL)
os.environ.update(dict(ANALYZER_RULES_V4='1',RULES_REEN_V2='1',RULES_REEN_V2_BTIER='none',RULES_TOD_V2='1',
  RULES_ACC_V2='1',EMIT_SAFE_ANCHORS='0',REEN_P4_FIX='1',TOD_T401='1',TOD_G4_COLS='1',AST_OK_COL='1',
  RULES_DOS_V2='1',RULES_V10='1',SOLC_BIN_DIR='/opt/solc',CUDA_VISIBLE_DEVICES=''))
import vulnerability_analyzer as VA
VT2CL={"Reentrancy":"Reentrancy","CallToUnknown":"CallToUnknown","UnusedReturn":"UnusedReturn",
  "Timestamp":"Timestamp","DenialOfService":"DoS","IntegerUO":"IntegerOU","IntegerOU":"IntegerOU",
  "AccessControl":"AccessControl","WeakAccessMod":"AccessControl","TOD":"TOD",
  "TransactionOrderDependence":"TOD","GasException":"DoSGas","MishandledException":"UnusedReturn"}
DASP2CL={'1':'Reentrancy','2':'AccessControl','3':'IntegerOU','4':'UnusedReturn','5':'DoS',
         '6':'OtherLogic','7':'TOD','8':'Timestamp','9':'OtherLogic','0':'OtherLogic','10':'OtherLogic'}
CGT='/home/user/ext_raw/cgt'
EXCLUDE={'SBcurated','SolidiFI'}
K=int(sys.argv[1]) if len(sys.argv)>1 else 40
CLASSES=["Reentrancy","AccessControl","IntegerOU","TOD","DoS","UnusedReturn","Timestamp"]

# fp_sol -> {class: set of holds}
perc=collections.defaultdict(lambda:collections.defaultdict(set))
for r in csv.DictReader(open(f'{CGT}/consolidated.csv',encoding='utf-8',errors='replace'),delimiter=';'):
    if r['dataset'] in EXCLUDE: continue
    cl=DASP2CL.get((r.get('dasp') or '').strip(),'OtherLogic')
    perc[r['fp_sol']][cl].add(r['property_holds'])
# contract-class label: VULN if any 't'; SAFE if 'f' present and no 't'
def label(fp,cl):
    hs=perc[fp].get(cl)
    if not hs: return None
    if 't' in hs: return 'VULN'
    if 'f' in hs: return 'SAFE'
    return None
# stratified sample of fp_sol per class/polarity
rng=random.Random(20261216)
want=set()
for cl in CLASSES:
    v=[fp for fp in perc if label(fp,cl)=='VULN']; s=[fp for fp in perc if label(fp,cl)=='SAFE']
    rng.shuffle(v); rng.shuffle(s)
    want.update(v[:K]); want.update(s[:K])
want=[fp for fp in want if os.path.isfile(f'{CGT}/source/{fp}.sol')]
print(f"evaluating {len(want)} unique CGT contracts (K={K}/class/polarity)",flush=True)

class TO(Exception): pass
signal.signal(signal.SIGALRM, lambda *a:(_ for _ in ()).throw(TO()))
def emitted(fp):
    signal.alarm(30)
    try: res=VA.UltimateVulnerabilityAnalyzer(f'{CGT}/source/{fp}.sol').analyze_functions() or {}
    except Exception: signal.alarm(0); return None
    signal.alarm(0)
    cls=set()
    for _f,vs in res.items():
        for v in vs:
            c=VT2CL.get(getattr(v,'vuln_type',None))
            if c: cls.add(c)
    return cls

fired={}  # fp -> emitted set
for i,fp in enumerate(want):
    e=emitted(fp)
    if e is not None: fired[fp]=e
    if (i+1)%50==0: print(f"  ..{i+1}/{len(want)}",flush=True)

print(f"\nRULE evaluation on CGT (verified labels). analyzed {len(fired)}/{len(want)}")
print(f"{'class':14}{'recall(TP)':>14}{'FP-rate':>14}{'precision':>12}")
for cl in CLASSES:
    tp=fn=fp_=tn=0
    for fpk,em in fired.items():
        lb=label(fpk,cl)
        if lb is None: continue
        hit=cl in em
        if lb=='VULN': tp+=hit; fn+=(not hit)
        else: fp_+=hit; tn+=(not hit)
    rec=tp/(tp+fn) if tp+fn else float('nan')
    fpr=fp_/(fp_+tn) if fp_+tn else float('nan')
    prec=tp/(tp+fp_) if tp+fp_ else float('nan')
    print(f"{cl:14}{f'{tp}/{tp+fn}={rec:.2f}':>14}{f'{fp_}/{fp_+tn}={fpr:.2f}':>14}{prec:>12.2f}")
print("\nNOTE: contract-level (does the rule fire the class anywhere) on CGT manually-verified")
print("VULN vs SAFE. precision here uses VERIFIED negatives -> a real FP measure, not the")
print("exploit-only proxy. Model/signature columns require the local checkpoint.")
