#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Materialize a TRAIN-ready set from the tiered corpus (CGT GOLD first — source is local).

Emits one row per contract with its CL10 multilabel (VERIFIED vulnerable classes) + the
verified-SAFE classes, a family id, and a family-disjoint split (train/calibration/holdout).
This is the labeled+split input the project's slicer/trainer consumes; it carries SOURCE
(CGT is a redistributable consolidation for research) so local can slice immediately.

GOLD only here (CGT verified). SILVER/WEAK are added later by pointing extra roots; keep
their weight low and NEVER let tool-silence mean SAFE.

Run on local:
  CGT_DIR=/home/deployer/cgt python3 pick_by_class/tiered_corpus_v1/build_tiered_trainset.py \
    > /home/deployer/vs-eval/pick_by_class/tiered_corpus_v1/trainset_cgt.jsonl
Coverage report prints to stderr.
"""
import os,sys,csv,hashlib,collections,json
CGT=os.environ.get('CGT_DIR','/home/user/ext_raw/cgt')
EXCLUDE={'SBcurated','SolidiFI'}                       # protected eval + synthetic
DASP2CL={'1':'Reentrancy','2':'AccessControl','3':'IntegerOU','4':'UnusedReturn','5':'DoS',
         '6':'OtherLogic','7':'TOD','8':'Timestamp','9':'OtherLogic','0':'OtherLogic','10':'OtherLogic'}
CL10=["Reentrancy","AccessControl","CallToUnknown","IntegerOU","TOD","DoS","UnusedReturn","Timestamp","DoSGas","OtherLogic"]

# fp_sol -> {cl10: set('t'/'f')}
perc=collections.defaultdict(lambda:collections.defaultdict(set))
for r in csv.DictReader(open(f'{CGT}/consolidated.csv',encoding='utf-8',errors='replace'),delimiter=';'):
    if r['dataset'] in EXCLUDE: continue
    cl=DASP2CL.get((r.get('dasp') or '').strip(),'OtherLogic')
    perc[r['fp_sol']][cl].add(r['property_holds'])

def split_of(fp):
    b=int(hashlib.sha1(('cgt:'+fp).encode()).hexdigest(),16)%100
    return 'holdout' if b<15 else ('calibration' if b<30 else 'train')

cov=collections.defaultdict(lambda:collections.Counter()); emitted=0; nosrc=0
for fp,cls in perc.items():
    src_path=f'{CGT}/source/{fp}.sol'
    if not os.path.isfile(src_path): nosrc+=1; continue
    vuln=sorted({c for c,h in cls.items() if 't' in h})
    safe=sorted({c for c,h in cls.items() if ('f' in h and 't' not in h)})
    if not vuln and not safe: continue
    sp=split_of(fp)
    try: code=open(src_path,encoding='utf-8',errors='replace').read()
    except Exception: nosrc+=1; continue
    row={'uid':'cgt:'+fp,'family':'cgt:'+fp,'source':'cgt','tier':'GOLD',
         'split':sp,'cl10_vuln':vuln,'cl10_safe':safe,
         'label_basis':'manual_property_verification(CGT)','weight':'GOLD',
         'source_sha256':hashlib.sha256(code.encode('utf-8','replace')).hexdigest(),
         'source_code':code}
    sys.stdout.write(json.dumps(row,ensure_ascii=False)+"\n"); emitted+=1
    for c in vuln: cov[(sp,'VULN')][c]+=1
    for c in safe: cov[(sp,'SAFE')][c]+=1

def rep(tag):
    print(f"\n[{tag}] per class:",file=sys.stderr)
    for sp in ('train','calibration','holdout'):
        v={c:cov[(sp,'VULN')][c] for c in CL10 if cov[(sp,'VULN')][c]}
        s={c:cov[(sp,'SAFE')][c] for c in CL10 if cov[(sp,'SAFE')][c]}
        print(f"  {sp:12} VULN={v}",file=sys.stderr)
        print(f"  {sp:12} SAFE={s}",file=sys.stderr)
print(f"emitted {emitted} contracts; no_source {nosrc}",file=sys.stderr)
rep("coverage")
print("\nNOTE: GOLD (CGT verified) only. Family-disjoint split by fp_sol hash "
      "(train70/cal15/holdout15). Feed source_code to the project slicer; map cl10_vuln->y, "
      "cl10_safe->verified negatives. Add SILVER/WEAK later at low weight (tool-silent != SAFE).",
      file=sys.stderr)
