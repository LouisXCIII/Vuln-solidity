#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Mine WEAK (tool-labelled) candidates for the starved classes CallToUnknown, DoSGas,
Timestamp from large local contract pools, because no published dataset labels these
separately at volume. A rule firing is a CANDIDATE (WEAK, low train weight), NOT a
confirmed TP; family-dedup by abstract hash; one row per (class, family).

Pools: CGT source (redistributable) + Zellic/fiesta (labels+hash only, source NOT
committed — license unverified). Emits provenance+hash manifest, no third-party source.
"""
import os,sys,glob,signal,collections,hashlib,json,re,random
sys.path.insert(0,'/home/user/Vuln-solidity')
import logging; logging.disable(logging.CRITICAL)
os.environ.update(dict(ANALYZER_RULES_V4='1',RULES_REEN_V2='1',RULES_REEN_V2_BTIER='none',RULES_TOD_V2='1',
  RULES_ACC_V2='1',EMIT_SAFE_ANCHORS='0',REEN_P4_FIX='1',TOD_T401='1',TOD_G4_COLS='1',AST_OK_COL='1',
  RULES_DOS_V2='1',RULES_V10='1',SOLC_BIN_DIR='/opt/solc',CUDA_VISIBLE_DEVICES=''))
import vulnerability_analyzer as VA
TARGET={'CallToUnknown','DoSGas','Timestamp'}
VT2CL={'CallToUnknown':'CallToUnknown','GasException':'DoSGas','Timestamp':'Timestamp'}
GOAL=1300
def absh(src):
    s=re.sub(r'/\*.*?\*/','',src,flags=re.S); s=re.sub(r'//[^\n]*','',s)
    s=re.sub(r'\s+',' ',s).strip().lower(); return hashlib.sha256(s.encode()).hexdigest()
def funcbody(src,name):
    m=re.search(r'function\s+'+re.escape(name)+r'\s*\(',src)
    if not m: return None
    i=src.find('{',m.end())
    if i<0: return None
    d=0;j=i
    while j<len(src):
        if src[j]=='{':d+=1
        elif src[j]=='}':
            d-=1
            if d==0:break
        j+=1
    return src[i:j+1]
class TO(Exception):pass
signal.signal(signal.SIGALRM,lambda*a:(_ for _ in()).throw(TO()))

pools=[]
for p in sorted(glob.glob('/home/user/ext_raw/cgt/source/*.sol')): pools.append(('cgt',p))
for base in ('/home/user/datasets_ext/fiesta_sample','/home/user/datasets_ext/fiesta_expanded'):
    for d in sorted(glob.glob(base+'/*/')):
        for p in glob.glob(d+'**/*.sol',recursive=True): pools.append(('zellic_fiesta',p))
for p in glob.glob('/home/user/dfhl_sources/**/*.sol',recursive=True): pools.append(('dhl',p))
random.Random(7).shuffle(pools)
MAXC=int(os.environ.get('MAXC','7000'))
pools=pools[:MAXC]
print(f"pool size: {len(pools)} contracts (cap {MAXC})",flush=True)

MANIFEST='pick_by_class/tiered_corpus_v1/WEAK_mined_rare_manifest.jsonl'
fam=collections.defaultdict(set)   # class -> set(abstract_hash)
# resume: load existing families if a partial manifest is present
if os.path.exists(MANIFEST):
    for l in open(MANIFEST):
        try: r=json.loads(l); fam[r['cl10']].add(r['abstract_sha256'])
        except Exception: pass
    print("resume: "+", ".join(f"{c}={len(fam[c])}" for c in TARGET),flush=True)
out=open(MANIFEST,'a')              # append + flush per row -> survives a kill
done=0
for tag,p in pools:
    if all(len(fam[c])>=GOAL for c in TARGET): break
    try: src=open(p,encoding='utf-8',errors='replace').read()
    except Exception: continue
    signal.alarm(25)
    try: res=VA.UltimateVulnerabilityAnalyzer(p).analyze_functions() or {}
    except Exception: signal.alarm(0); continue
    signal.alarm(0); done+=1
    for fnkey,vs in res.items():
        for v in vs:
            cl=VT2CL.get(getattr(v,'vuln_type',None))
            if cl not in TARGET or len(fam[cl])>=GOAL: continue
            body=funcbody(src,str(fnkey).split('::')[-1])
            if not body: continue
            h=absh(body)
            if h in fam[cl]: continue
            fam[cl].add(h)
            row={'uid':f'{cl}:{h[:16]}','source':'mined_'+tag,'tier':'WEAK','cl10':cl,
                 'label':'VULN_WEAK','label_basis':'rule_fired(%s); candidate not confirmed'%getattr(v,'pattern_id',None),
                 'family':cl+':'+h[:16],'abstract_sha256':h,'pattern_id':getattr(v,'pattern_id',None),
                 'provenance':{'pool':tag,'file':os.path.basename(p),'fn':fnkey},
                 'redistribute_source':(tag=='cgt'),'split':'quarantine',
                 'gates_before_use':['weak_low_weight','family_dedup_vs_protected','rule_match_not_TP']}
            out.write(json.dumps(row,ensure_ascii=False)+"\n"); out.flush()
    if done%200==0: print(f"  ..{done} contracts | "+", ".join(f"{c}={len(fam[c])}" for c in TARGET),flush=True)
out.close()
print(f"\nDONE. analyzed {done} contracts (this run)")
for c in TARGET: print(f"  {c:14} {len(fam[c])} families")
EOF
