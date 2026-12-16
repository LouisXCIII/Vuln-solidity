#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build BLIND human-adjudication packets for the 457 automatic_rule CVEs so a human
can confirm the CL10 class (raising class-confirmed gold). Charter: Claude does NOT
fill these; the machine class is HIDDEN in the sealed key, never shown in the packet.
No third-party contract source is committed -- packets reference local path+span; the
human materialises code locally. Priority: non-IntegerOU machine-class first (the few
that could help bottleneck classes), then IntegerOU."""
import json,os,hashlib
BASE="/home/user/datasets_ext/cve_smart_contracts_zenodo/x/CVE-Smart-Contracts-2026-08-14"
OUT="/home/user/Vuln-solidity/pick_by_class/holdout_v1/adjudication_cve_v1"
os.makedirs(OUT,exist_ok=True)
SWC_CL={"SWC-101":"IntegerOU","SWC-107":"Reentrancy","SWC-114":"TOD","SWC-104":"UnusedReturn",
  "SWC-113":"DoS","SWC-128":"DoSGas","SWC-116":"Timestamp","SWC-105":"AccessControl",
  "SWC-106":"AccessControl","SWC-115":"AccessControl","SWC-112":"CallToUnknown"}
def prim(L,ns):
    v=(L or {}).get(ns,{}).get('primary'); return v.get('id') if isinstance(v,dict) else v
cve=json.load(open(f"{BASE}/cve.json"))['records']
lab=json.load(open(f"{BASE}/labeling/labels.json"))['records']
items=[]
for cid,rec in cve.items():
    if (lab.get(cid,{}).get('source') or {}).get('kind')!='automatic_rule': continue
    loc=(rec.get('localization') or {}).get('locations') or []
    fn=loc[0].get('function',{}) if loc else {}
    if not (fn.get('start_line') and fn.get('end_line')): continue
    swc=prim(rec.get('labels'),'SWC'); cwe=prim(rec.get('labels'),'CWE')
    mcl=SWC_CL.get(swc) or "OtherLogic"
    sp=f"data/contract_sources/{cid}.sol"
    items.append((mcl,cid,swc,cwe,fn,sp,loc[0].get('contract')))
# priority: non-IntegerOU first
items.sort(key=lambda t:(t[0]=="IntegerOU", t[0], t[1]))
CHOICES=["Reentrancy","AccessControl","IntegerOU","UnusedReturn","Timestamp","DoSGas","TOD",
         "DoS","CallToUnknown","OtherLogic(non-vuln-or-out-of-scope)"]
sealed=[]; packets=[]; templ=[]
for i,(mcl,cid,swc,cwe,fn,sp,contract) in enumerate(items):
    uid=f"CVEADJ-{i:04d}"
    sealed.append({"uid":uid,"cve_id":cid,"machine_cl10":mcl,"swc":swc,"cwe":cwe,
                   "source_path":os.path.join(BASE,sp),
                   "span":[fn.get('start_line'),fn.get('end_line')],"fn":fn.get('signature'),
                   "contract":contract,"class_source":"automatic_rule"})
    packets.append({"uid":uid,"priority":("B-IntegerOU" if mcl=="IntegerOU" else "A-bottleneck-candidate"),
                    "local_source":os.path.join(BASE,sp),
                    "span":[fn.get('start_line'),fn.get('end_line')],"function":fn.get('signature'),
                    "note":"a CVE was issued for this contract (human-attested positive). Read the function at the span and assign the CL10 class.",
                    "cl10_choices":CHOICES})
    templ.append({"uid":uid,"label":"","cl10":"","justification":""})
def wj(p,rows):
    open(p,"w").write("\n".join(json.dumps(r,ensure_ascii=False) for r in rows)+"\n")
wj(f"{OUT}/sealed_key.jsonl",sealed)
wj(f"{OUT}/packets_index.jsonl",packets)
wj(f"{OUT}/adjudications_TEMPLATE.jsonl",templ)
nA=sum(1 for p in packets if p["priority"].startswith("A"))
json.dump({"total_packets":len(packets),"priority_A_bottleneck":nA,"priority_B_integerou":len(packets)-nA,
           "sealed_key_sha256":hashlib.sha256(open(f"{OUT}/sealed_key.jsonl",'rb').read()).hexdigest(),
           "charter":"machine class hidden; Claude does not fill; human assigns CL10; non-LLM gold only"},
          open(f"{OUT}/manifest.json","w"),indent=2)
print(json.dumps({"total":len(packets),"A_bottleneck":nA,"B_integerou":len(packets)-nA},indent=2))
# show the priority-A ones (the valuable minority)
print("\nPriority-A (machine-class != IntegerOU) -> could raise bottleneck-class gold:")
for mcl,cid,swc,cwe,fn,sp,contract in [it for it in items if it[0]!="IntegerOU"]:
    print(f"  {cid:18} machine={mcl:14} SWC={swc} fn={fn.get('signature')}")
