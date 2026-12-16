#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MODEL-on-CGT eval — the direct counterpart of eval_rules_on_cgt.py.
Runs the trained model (slice->encode->GraphBilinearVulnModel->sigmoid>=thresholds) over
CGT contracts with manually-verified labels and reports, per class, MODEL recall / FP-rate /
precision against VERIFIED VULN and VERIFIED SAFE — directly comparable to the RULE table in
EVAL_RULE_ON_GOLD_2026-12-16.md.

Needs the project runtime (solcx + torch) + the fold checkpoint + CGT source locally.
Run with the project interpreter, e.g.:
  MODEL_CHECKPOINT=/path/fold0_epoch14_f10.9661.pt CGT_DIR=/path/cgt \
  PYTHONHASHSEED=0 /home/lvnhuong/anaconda3/bin/python3 -I \
    pick_by_class/tiered_corpus_v1/eval_model_on_cgt.py 80
"""
import os,sys,csv,signal,collections,random
HERE=os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE,'..','consolidated_v1'))
import importlib.util
# import the model machinery from model_eval_adapter.py
_spec=importlib.util.spec_from_file_location("mea", os.path.join(HERE,'..','consolidated_v1','model_eval_adapter.py'))
MEA=importlib.util.module_from_spec(_spec); _spec.loader.exec_module(MEA)

CGT=os.environ.get('CGT_DIR','/home/user/ext_raw/cgt')
DASP2CL={'1':'Reentrancy','2':'AccessControl','3':'IntegerOU','4':'UnusedReturn','5':'DoS',
         '6':'OtherLogic','7':'TOD','8':'Timestamp','9':'OtherLogic','0':'OtherLogic','10':'OtherLogic'}
CLASSES=["Reentrancy","AccessControl","IntegerOU","TOD","DoS","UnusedReturn","Timestamp"]

perc=collections.defaultdict(lambda:collections.defaultdict(set))
for r in csv.DictReader(open(f'{CGT}/consolidated.csv',encoding='utf-8',errors='replace'),delimiter=';'):
    if r['dataset'] in ('SBcurated','SolidiFI'): continue
    cl=DASP2CL.get((r.get('dasp') or '').strip(),'OtherLogic')
    perc[r['fp_sol']][cl].add(r['property_holds'])
def label(fp,cl):
    hs=perc[fp].get(cl)
    if not hs: return None
    if 't' in hs: return 'VULN'
    if 'f' in hs: return 'SAFE'
rng=random.Random(20261216); K=int(sys.argv[1]) if len(sys.argv)>1 else 80
want=set()
for cl in CLASSES:
    v=[fp for fp in perc if label(fp,cl)=='VULN']; s=[fp for fp in perc if label(fp,cl)=='SAFE']
    rng.shuffle(v); rng.shuffle(s); want.update(v[:K]); want.update(s[:K])
want=[fp for fp in want if os.path.isfile(f'{CGT}/source/{fp}.sol')]

ckpt=os.environ.get('MODEL_CHECKPOINT')
assert ckpt and os.path.exists(ckpt), "set MODEL_CHECKPOINT to the fold .pt"
model,thr,max_len=MEA.load_model(ckpt)
print(f"model loaded (max_len={max_len}); evaluating {len(want)} CGT contracts (K={K})",flush=True)

signal.signal(signal.SIGALRM, lambda *a:(_ for _ in ()).throw(Exception()))
def predicted_classes(src):
    cls=set()
    for nm,ln in MEA.functions_of(src):
        signal.alarm(60)
        try: r=MEA.encode_item(src,nm,ln,max_len)
        except Exception: signal.alarm(0); continue
        signal.alarm(0)
        if r is None: continue
        try: cls|=MEA.predict(model,thr,*r)
        except Exception: pass
    return cls

per=collections.defaultdict(lambda:dict(tp=0,fn=0,fp=0,tn=0)); done=0
for i,fp in enumerate(want):
    src=open(f'{CGT}/source/{fp}.sol',encoding='utf-8',errors='replace').read()
    pc=predicted_classes(src); done+=1
    for cl in CLASSES:
        y=label(fp,cl)
        if y is None: continue
        hit=cl in pc; d=per[cl]
        if y=='VULN': d['tp']+=hit; d['fn']+=(not hit)
        else: d['fp']+=hit; d['tn']+=(not hit)
    if (i+1)%40==0: print(f"  ..{i+1}/{len(want)}",flush=True)

print(f"\nMODEL-on-CGT (verified labels). analyzed {done}")
print(f"{'class':14}{'recall':>12}{'FP-rate':>12}{'precision':>12}")
for cl in CLASSES:
    d=per[cl]
    nv=d['tp']+d['fn']; ns=d['fp']+d['tn']
    rec=d['tp']/nv if nv else float('nan')
    fpr=d['fp']/ns if ns else float('nan')
    prec=d['tp']/(d['tp']+d['fp']) if (d['tp']+d['fp']) else float('nan')
    rec_s="%d/%d=%.2f"%(d['tp'],nv,rec)
    fpr_s="%d/%d=%.2f"%(d['fp'],ns,fpr)
    print("%-14s%12s%12s%12.2f"%(cl,rec_s,fpr_s,prec))
print("\nCompare to RULE table in EVAL_RULE_ON_GOLD_2026-12-16.md (same CGT verified labels).")
