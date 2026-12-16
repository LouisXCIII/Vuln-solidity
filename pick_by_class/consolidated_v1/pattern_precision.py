#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Per-pattern_id precision proxy on DeFiHackLabs exploit-confirmed victims.
Truth = exploited function (spans.fn + entry_functions) + incident class.
For each VA pattern_id: P_strict = (alerts on true fn AND matching class)/(all its alerts),
plus #incidents it scores a TP on (coverage). Tests whether any rule-selection operating
point reaches high precision at usable coverage. Conservative (exploited-fn-only) -> P is
an UNDER-estimate; a proxy, not the blind holdout PPV. Run from repo root."""
import os,sys,json,signal,collections
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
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
signal.signal(signal.SIGALRM, lambda *a:(_ for _ in ()).throw(Exception("TO")))
D=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
v2=json.load(open(os.path.join(D,'dfhl_mech_v2/dfhl_mech_v2.json')))
v2b=json.load(open(os.path.join(D,'dfhl_mech_v2/dfhl_mech_v2b.json')))
seen=set(); inc=[]
for it in v2+v2b:
    k=(str(it.get('chain')),(it.get('victim') or '').lower())
    if k in seen: continue
    seen.add(k)
    if it.get('cl10') in ('OtherLogic',None): continue
    inc.append(it)
pat=collections.defaultdict(lambda:[0,0,set(),collections.Counter()])
for idx,it in enumerate(inc):
    sp=(it.get('spans') or [{}])[0].get('path'); path=resolve(sp) if sp else None
    if not path: continue
    truefns={base(s.get('fn')) for s in (it.get('spans') or []) if s.get('fn')} | {base(f) for f in (it.get('entry_functions') or [])}
    want=it['cl10']
    signal.alarm(45)
    try: res=VA.UltimateVulnerabilityAnalyzer(path).analyze_functions() or {}
    except Exception: signal.alarm(0); continue
    signal.alarm(0)
    for fnkey,vs in res.items():
        fn_hit=base(fnkey) in truefns
        for v in vs:
            cl=VT2CL.get(getattr(v,'vuln_type',None))
            if cl is None: continue
            pid=getattr(v,'pattern_id',None) or f"<none:{getattr(v,'vuln_type','?')}>"
            d=pat[pid]; d[1]+=1; d[3][cl]+=1
            if fn_hit and cl==want: d[0]+=1; d[2].add(idx)
print(f"{'pattern_id':28} {'P_strict':>9} {'tp/n':>9} {'#inc':>5}  class")
rows=[(pid,d[0]/d[1],d[0],d[1],len(d[2]),d[3].most_common(1)[0][0]) for pid,d in pat.items() if d[1]>=5]
for pid,p,tp,n,ni,cls in sorted(rows,key=lambda r:(-r[1],-r[3])):
    print(f"{pid[:28]:28} {p:9.3f} {tp:>4}/{n:<4} {ni:>5}  {cls}")
keep={pid for pid,p,tp,n,ni,cls in rows if p>=0.5}
ktp=sum(pat[pid][0] for pid in keep); kn=sum(pat[pid][1] for pid in keep)
kinc=set().union(*[pat[pid][2] for pid in keep]) if keep else set()
print(f"\nSELECTOR keep P_strict>=0.5 (n>=5): {len(keep)} rules; pooled P={ktp}/{kn}" +
      (f"={ktp/kn:.3f}" if kn else "") + f"; incident recall {len(kinc)}/{len(inc)}")
