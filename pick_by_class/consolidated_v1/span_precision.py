#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Function/span-level precision PROXY on DeFiHackLabs exploit-confirmed victims.

Ground truth per incident: the exploited functions (spans[].fn + entry_functions) and
the incident's CL10 class. analyze_functions() returns {function_name: [alerts]}.
An alert is a TP iff it fires on a true exploited function AND its class == incident class.

Metrics (aggregate over contracts, one incident = one family):
  P_fn     = alerts on a true exploited function / all alerts        (any class)
  P_strict = alerts on true function AND matching class / all alerts
  per-class P_strict among alerts emitted for that class.
CONSERVATIVE caveat: only the EXPLOITED function is labelled true; other genuinely
vulnerable functions are unlabelled -> P is an UNDER-estimate (lower-ish bound). Not
blind, not prevalence-representative; a proxy, not the holdout PPV.
"""
import os,sys,json,signal,collections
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
def resolve(p):
    for r in ROOTS:
        q=os.path.join(r,p)
        if os.path.isfile(q): return q
def base(n): return str(n).split("::")[-1].split(".")[-1].strip().lower()
class TO(Exception): pass
signal.signal(signal.SIGALRM, lambda *a:(_ for _ in ()).throw(TO()))

v2=json.load(open('/home/user/Vuln-solidity/pick_by_class/dfhl_mech_v2/dfhl_mech_v2.json'))
v2b=json.load(open('/home/user/Vuln-solidity/pick_by_class/dfhl_mech_v2/dfhl_mech_v2b.json'))
seen=set(); inc=[]
for it in v2+v2b:
    k=(str(it.get('chain')),(it.get('victim') or '').lower())
    if k in seen: continue
    seen.add(k)
    if it.get('cl10') in ('OtherLogic',None): continue
    inc.append(it)

tot=0; on_fn=0; strict=0; keyshow=0
per=collections.defaultdict(lambda:[0,0])   # class -> [strict_tp_in_class, alerts_in_class]
contract_P=[]
for it in inc:
    sp=(it.get('spans') or [{}])[0].get('path'); path=resolve(sp) if sp else None
    if not path: continue
    truefns={base(s.get('fn')) for s in (it.get('spans') or []) if s.get('fn')} \
            | {base(f) for f in (it.get('entry_functions') or [])}
    want=it['cl10']
    signal.alarm(45)
    try: res=VA.UltimateVulnerabilityAnalyzer(path).analyze_functions() or {}
    except Exception: signal.alarm(0); continue
    signal.alarm(0)
    c_tot=c_strict=0
    for fnkey,vs in res.items():
        if keyshow<3: print("  sample fn-key:",repr(fnkey)); keyshow+=1
        fb=base(fnkey); fn_hit=fb in truefns
        for v in vs:
            cl=VT2CL.get(getattr(v,'vuln_type',None))
            if cl is None: continue
            tot+=1; c_tot+=1
            per[cl][1]+=1
            if fn_hit: on_fn+=1
            if fn_hit and cl==want:
                strict+=1; c_strict+=1; per[cl][0]+=1
    if c_tot: contract_P.append(c_strict/c_tot)

print(f"\nincidents scored: {len(contract_P)}  total detector alerts: {tot}")
print(f"P_fn     (alert on an exploited function, any class): {on_fn}/{tot} = {on_fn/tot:.3f}")
print(f"P_strict (exploited function AND matching class)     : {strict}/{tot} = {strict/tot:.3f}")
if contract_P:
    cp=sorted(contract_P); print(f"per-contract P_strict: mean {sum(cp)/len(cp):.3f}  median {cp[len(cp)//2]:.3f}")
print("\nper-class P_strict (strict_tp / alerts emitted for that class):")
for c in sorted(per,key=lambda k:-per[k][1]):
    tp,n=per[c]; print(f"  {c:14} {tp}/{n} = {tp/n:.3f}" if n else f"  {c:14} 0/0")
print("\nNOTE: only the exploited function is labelled true -> UNDER-estimate; proxy, not blind holdout PPV.")
