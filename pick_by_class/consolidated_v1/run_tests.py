#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Runnable pipeline tests with REAL labels (non-LLM gold):
   A) RECALL on DeFiHackLabs exploit-confirmed detector-class positives (coarse: does
      VA emit the matching CL10 anywhere in the victim source).
   B) FIRING-RATE on MSC audit-VERIFIED non-vulnerable functions (how often VA fires
      any detector-class alert) -> an FP-pressure proxy (NOT a prevalence PPV).
Caveats: coarse (file-level, not span); MSC functions out of context; neither is the
pre-registered blind holdout. These measure recall + firing pressure, not certified PPV.
"""
import os,sys,json,csv,glob,signal,collections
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
ROOTS=["/home/user/dfhl_sources","/home/user/dfhl_sources_sfy","/home/user/dfhl_sources_px"]
class TO(Exception): pass
def _a(*x): raise TO()
signal.signal(signal.SIGALRM,_a)

def emitted_cl10(path, budget=45):
    signal.alarm(budget)
    try:
        res=VA.UltimateVulnerabilityAnalyzer(path).analyze_functions() or {}
    except Exception as e:
        signal.alarm(0); return None,str(e)[:60]
    signal.alarm(0)
    cls=collections.Counter(); n=0
    for _fn,vs in res.items():
        for v in vs:
            n+=1
            cl=VT2CL.get(getattr(v,'vuln_type',None))
            if cl: cls[cl]+=1
    return (cls,n),None

def resolve(p):
    for r in ROOTS:
        q=os.path.join(r,p)
        if os.path.isfile(q): return q
    return None

# ---------- A) RECALL on dfhl confirmed ----------
v2=json.load(open('/home/user/Vuln-solidity/pick_by_class/dfhl_mech_v2/dfhl_mech_v2.json'))
v2b=json.load(open('/home/user/Vuln-solidity/pick_by_class/dfhl_mech_v2/dfhl_mech_v2b.json'))
seen=set(); inc=[]
for it in v2+v2b:
    k=(str(it.get('chain')),(it.get('victim') or '').lower())
    if k in seen: continue
    seen.add(k)
    if it.get('cl10') in ('OtherLogic',None): continue
    inc.append(it)
print(f"[A] DeFiHackLabs confirmed detector-class incidents: {len(inc)}",flush=True)
rec=collections.defaultdict(lambda:[0,0]); firings=[]; errs=0
for i,it in enumerate(inc):
    sp=(it.get('spans') or [{}])[0].get('path')
    path=resolve(sp) if sp else None
    if not path: errs+=1; continue
    r,err=emitted_cl10(path)
    if err: errs+=1; continue
    cls,n=r; firings.append(n)
    want=it['cl10']; rec[want][1]+=1
    if cls.get(want,0)>0: rec[want][0]+=1
    if (i+1)%20==0: print(f"  ..{i+1}/{len(inc)}",flush=True)
print("\n[A] RECALL (coarse, file-level) on exploit-confirmed positives:")
th=tn=0
for c in sorted(rec,key=lambda k:-rec[k][1]):
    h,t=rec[c]; th+=h; tn+=t
    print(f"  {c:14} {h}/{t}  = {h/t:.2f}" if t else f"  {c:14} 0/0")
print(f"  {'OVERALL':14} {th}/{tn} = {th/tn:.2f}" if tn else "")
if firings:
    fs=sorted(firings); print(f"  firing pressure: mean {sum(fs)/len(fs):.1f} detector-alerts/contract, median {fs[len(fs)//2]}, max {fs[-1]} (errs {errs})")

# ---------- B) FIRING-RATE on MSC verified non-vuln ----------
import tempfile
msc=list(csv.DictReader(open('/home/user/datasets_ext/msc_vuln_functions/db-verified.csv',encoding='utf-8',errors='replace')))
N=int(sys.argv[1]) if len(sys.argv)>1 else 300
msc=msc[:N]
print(f"\n[B] MSC audit-verified NON-vuln functions sampled: {len(msc)}",flush=True)
fire=0; comp=0; perc=collections.Counter(); errB=0
tmpd=tempfile.mkdtemp()
for i,r in enumerate(msc):
    fn=r.get('function') or ''
    if not fn.strip(): continue
    comp+=1
    src="// SPDX-License-Identifier: MIT\npragma solidity ^0.8.0;\ncontract W {\n"+fn+"\n}\n"
    p=os.path.join(tmpd,f"w{i}.sol"); open(p,'w').write(src)
    res,err=emitted_cl10(p,budget=20)
    if err: errB+=1; continue
    cls,n=res
    if sum(cls.values())>0:
        fire+=1
        for c in cls: perc[c]+=1
    if (i+1)%100==0: print(f"  ..{i+1}/{len(msc)}",flush=True)
print(f"\n[B] firing on verified NON-vuln: {fire}/{comp} = {fire/comp:.2f} functions raise >=1 detector-alert (errs {errB})")
print("    by class:",dict(perc.most_common()))
print("\nNOTE: coarse file-level recall + out-of-context firing proxy; NOT the blind prevalence holdout.")
