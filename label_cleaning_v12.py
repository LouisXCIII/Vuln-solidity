#!/usr/bin/env python3
"""LABEL CLEANING v12 — làm sạch nhãn theo TẦNG (grounded theo prov), honest.
Không chế nhãn giả; chỉ (1) gán tầng tin cậy, (2) hạ weight nguồn nhiễu, (3) zero ca SAI rõ.
Dùng được trong trainer (gọi clean_row) + chạy audit để đo tác động.
  python3 label_cleaning_v12.py audit   -> thống kê tầng + ca bị zero
"""
import sys, gzip, json
from collections import Counter
CL=['IntegerOU','DoS','Reentrancy','CallToUnknown','DoSGas','UncheckedCall','TOD','Timestamp','UnusedReturn','AccessControl']
# TẦNG nguồn (grounded theo code labeling)
GOLD={'auditor','dataset_author_manual','huanggai_manual','scrubd_human','smartbugs_curated','gold','textbook'}
CONS={'consensus'}
TOOL={'tool_slither','tool_slither_low','clone_detector'}
RULE={'definition','def_weak','dataset_author_rule','ac_candidate','raw_weak','bccc_folder'}
JUDGE={'judge','judge_qa'}
SYN={'synthetic'}
# weight theo tầng (tin GOLD nhất, SYNTHETIC thấp nhất)
TIER_W={'GOLD':1.0,'CONSENSUS':0.9,'TOOL':0.6,'RULE':0.5,'JUDGE':0.4,'SYN':0.25,'?':0.3}
def tier_of(srcs):
    if any(s in GOLD for s in srcs): return 'GOLD'
    if any(s in CONS for s in srcs): return 'CONSENSUS'
    if any(s in TOOL for s in srcs): return 'TOOL'
    if any(s in RULE for s in srcs): return 'RULE'
    if any(s in JUDGE for s in srcs): return 'JUDGE'
    if any(s in SYN for s in srcs): return 'SYN'
    return '?'
def clean_row(r):
    """-> (clean_y[10], tier_w[10], flags) — nhãn sạch + weight theo tầng + cờ ca bị zero."""
    y=r.get('y') or [0]*10; yw=r.get('y_weak') or [0]*10; base_w=r.get('w') or [0.0]*10; pv=r.get('prov') or {}
    era=str(r.get('pragma_era') or '')
    cy=list(y); w=[0.0]*10; flags=[]
    for c in range(10):
        # y=0 with a positive primary weight is an explicit negative.  Its
        # source policy is already represented by base_w; it normally has no
        # positive provenance entry, so preserve it with an identity scale.
        if y[c]==0 and base_w[c]>0:
            w[c]=1.0; continue
        if not (y[c]==1 or yw[c]==1): continue
        s=pv.get(CL[c]) or []; s=[str(p).split(':')[0] for p in (s if isinstance(s,list) else [s])]
        t=tier_of(s); wt=TIER_W[t]
        # pragma_era is categorical. Only these two categories mean >=0.8;
        # lexical comparison also matched '<0.4', 'none', and 'other'.
        if c==0 and era in ('0.8','>0.8') and t in ('RULE','TOOL','?'):
            cy[c]=0; w[c]=0.0; flags.append('IntegerOU_safemath_zeroed'); continue
        # def_weak/raw_weak lọt vào confident -> hạ xuống weak-tier weight
        if y[c]==1 and t=='RULE' and all(x in {'def_weak','raw_weak'} for x in s):
            w[c]=0.35; flags.append(f'{CL[c]}_weak_in_confident_demoted'); continue
        w[c]=wt
    return cy, w, flags
def audit():
    P='external_benchmarks/dataset_v11/train.jsonl.gz'
    tier_cnt=dict((c,Counter()) for c in range(10)); zeroed=Counter(); demoted=Counter(); n=0
    for l in gzip.open(P,'rt'):
        r=json.loads(l); n+=1
        cy,w,flags=clean_row(r)
        pv=r.get('prov') or {}; y=r.get('y') or [0]*10; yw=r.get('y_weak') or [0]*10
        for c in range(10):
            if y[c]==1 or yw[c]==1:
                s=pv.get(CL[c]) or []; s=[str(p).split(':')[0] for p in (s if isinstance(s,list) else [s])]
                tier_cnt[c][tier_of(s)]+=1
        for f in flags:
            if 'safemath' in f: zeroed[f]+=1
            if 'demoted' in f: demoted[f.split('_')[0]]+=1
    print(f'quét {n} rows\n')
    print(f"{'Lớp':13s}{'GOLD':>7}{'CONS':>7}{'TOOL':>6}{'RULE':>8}{'JUDGE':>6}{'SYN':>6}")
    for c in range(10):
        t=tier_cnt[c]
        print(f"{CL[c]:13s}{t['GOLD']:>7}{t['CONSENSUS']:>7}{t['TOOL']:>6}{t['RULE']:>8}{t['JUDGE']:>6}{t['SYN']:>6}")
    print(f"\n>>> IntegerOU SafeMath ZEROED: {sum(zeroed.values())}")
    print(f">>> weak-in-confident DEMOTED: {dict(demoted)}")
if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='audit': audit()
    else: print('usage: python3 label_cleaning_v12.py audit')
