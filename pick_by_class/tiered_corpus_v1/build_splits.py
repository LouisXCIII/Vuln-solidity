#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""(2) Family-dedup across GOLD(CGT) ∪ consolidated_v1 ∪ SILVER(SmartBugs-Wild) and cut
train / calibration / holdout with every family in exactly ONE split.

Rules: family = normalized contract address when present, else source fingerprint/family.
Keep highest tier per family (GOLD-exploit > GOLD-manual(CGT) > SILVER > WEAK). HOLDOUT is
forced for CVE families and BlockBench (never train / never tune). CALIBRATION is a
family-disjoint hash slice of GOLD (threshold selection only). TRAIN = remaining GOLD +
all SILVER/WEAK. Report per-class × split × tier. Protected-set dedup is still owed to the
formal machine (flagged)."""
import json,hashlib,collections,os,re

SP="/tmp/claude-0/s/831440846204/scratchpad/consolidated"
REPO="/home/user/Vuln-solidity/pick_by_class"
def norm_addr(a):
    if not a: return None
    a=str(a).lower().strip()
    m=re.search(r'0x[0-9a-f]{40}', a)
    return m.group(0) if m else None

TIER_RANK={'GOLD-exploit':4,'GOLD':3,'SILVER':2,'WEAK':1}
rows=[]   # (family, cl10set, tier, source, label, addr, forced_holdout)

# --- GOLD: CGT ---
for l in open(f"{REPO}/tiered_corpus_v1/GOLD_cgt_manifest.jsonl"):
    r=json.loads(l); a=norm_addr(r.get('addr'))
    fam=a or r.get('family') or r['uid']
    rows.append(dict(family=fam, cl10={r['cl10']}, tier='GOLD', source='cgt',
                     label=r['label'], addr=a, hold=False))
# --- consolidated_v1 (GOLD-exploit confirmed, WEAK rest, CVE->holdout) ---
for l in open(f"{REPO}/consolidated_v1/manifest.jsonl"):
    r=json.loads(l)
    prov=r.get('provenance') or {}
    a=norm_addr(prov.get('victim') or prov.get('address') or prov.get('addr'))
    fam=a or r.get('family') or r['uid']
    ls=r.get('label_state'); src=r.get('source')
    if ls=='excluded': continue
    if src=='cve_smart_contracts':
        tier='GOLD' if ls=='confirmed' else 'WEAK'; hold=True       # CVE -> candidate holdout
    elif ls=='confirmed':
        tier='GOLD-exploit'; hold=False
    elif ls=='negative_candidate':
        tier='GOLD'; hold=False
    else:
        tier='WEAK'; hold=False
    rows.append(dict(family=fam, cl10={r['cl10']}, tier=tier, source=src,
                     label=('VULN' if ls in ('confirmed','positive_class_uncertain','uncertain') else 'SAFE'),
                     addr=a, hold=hold))
# --- SILVER: SmartBugs-Wild ---
for l in open(f"{SP}/silver_sbwild.jsonl"):
    r=json.loads(l); a=norm_addr(r.get('address'))
    fam=a or r['uid']
    rows.append(dict(family=fam, cl10=set(r.get('cl10_multi') or []), tier='SILVER',
                     source='smartbugs_wild', label='VULN', addr=a, hold=False))
# --- HOLDOUT: BlockBench (separate source; count only if present) ---
bb_dir="/home/user/ext_raw/blockbench"
bb_n=0
for root,_,fs in os.walk(os.path.join(bb_dir,'dataset')):
    for fn in fs:
        if fn.endswith('.sol'): bb_n+=1
# collapse families: keep highest tier; union cl10; forced-holdout sticky
fam=collections.OrderedDict()
for r in rows:
    k=r['family']
    if k not in fam:
        fam[k]=dict(cl10=set(r['cl10']), tier=r['tier'], hold=r['hold'], label=r['label'], src={r['source']})
    else:
        f=fam[k]; f['cl10']|=r['cl10']; f['src'].add(r['source'])
        if TIER_RANK[r['tier']]>TIER_RANK[f['tier']]: f['tier']=r['tier']; f['label']=r['label']
        f['hold']=f['hold'] or r['hold']
# assign split
def bucket(k): return int(hashlib.sha1(k.encode()).hexdigest(),16)%100
split=collections.Counter()
per=collections.defaultdict(lambda:collections.Counter())   # (split,tier)->cl10 counts
CAL_PCT=15
for k,f in fam.items():
    if f['hold']:
        s='holdout'
    elif f['tier'] in ('GOLD','GOLD-exploit') and bucket(k)<CAL_PCT:
        s='calibration'
    else:
        s='train'
    split[s]+=1
    for c in f['cl10']:
        per[(s,f['tier'])][c]+=1
# report
CL=["Reentrancy","AccessControl","CallToUnknown","IntegerOU","TOD","DoS","UnusedReturn","Timestamp","DoSGas","OtherLogic"]
print(f"raw rows: {len(rows)} -> unique families: {len(fam)}")
print(f"split (families): {dict(split)}  | BlockBench .sol files (holdout, separate): {bb_n}")
# cross-source overlap (families seen in >1 source)
multi=sum(1 for f in fam.values() if len(f['src'])>1)
print(f"families with >1 source (deduped overlap): {multi}")
for s in ('train','calibration','holdout'):
    print(f"\n== {s.upper()} families per class (by tier) ==")
    tiers=sorted({t for (ss,t) in per if ss==s}, key=lambda t:-TIER_RANK[t])
    hdr="  {:14}".format("class")+''.join(f"{t:>14}" for t in tiers)
    print(hdr)
    for c in CL:
        vals=[per[(s,t)][c] for t in tiers]
        if any(vals): print("  {:14}".format(c)+''.join(f"{v:>14}" for v in vals))
# save split assignment
with open(f"{REPO}/tiered_corpus_v1/split_assignment.jsonl","w") as o:
    for k,f in fam.items():
        s='holdout' if f['hold'] else ('calibration' if (f['tier'] in ('GOLD','GOLD-exploit') and bucket(k)<CAL_PCT) else 'train')
        o.write(json.dumps({'family':k,'split':s,'tier':f['tier'],'cl10':sorted(f['cl10']),
                            'label':f['label'],'sources':sorted(f['src'])})+"\n")
print(f"\nwrote split_assignment.jsonl ({len(fam)} families)")
