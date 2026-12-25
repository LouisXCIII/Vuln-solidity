"""Pass 2: drop screened functions (screens BEFORE families), then the reference union-gate clustering of tools_dosgas_count_v1 on the rest."""
import sys,json,gzip,pickle,hashlib,collections,os,glob
sys.path.insert(0,'/home/user/w')
from load_local_script import X
import numpy as np
from multiprocessing import Pool
np.seterr(all='ignore')
W='/home/user/w/'
def shmh(t):
    s=X.sh(t.split(' '));return s,(X.mh(s) if s else None)
def cgtf(p):
    src=open(p,encoding='utf-8',errors='ignore').read()
    return [' '.join(t) for t in map(X.toks,X.fns(src)) if len(t)>=X.MINTOK]
def bands(m): return [(b,m[b*X.RW:(b+1)*X.RW].tobytes()) for b in range(X.B)]
def jac(a,b): return len(a&b)/max(1,len(a|b))
def index(M):
    g=collections.defaultdict(list)
    for i,m in enumerate(M):
        if m is not None:
            for k in bands(m): g[k].append(i)
    return g
if __name__=='__main__':
    T,out=pickle.load(open(W+'g1.pkl','rb'));P=Pool(4)
    SM=P.map(shmh,T,chunksize=200);Sh=[a for a,_ in SM];Mh=[b for _,b in SM];NT=[t.count(' ')+1 if t else 0 for t in T]
    canon=[hashlib.sha256(t.encode('utf-8','surrogateescape')).hexdigest() for t in T]
    reason=[set() for _ in T]
    # CGT holdout, functions >= 40 tokens, J >= .5
    anch=[l.strip() for l in open('/home/user/pack/cgt_holdout_anchor_ids.txt')];fp=[p for p in ('/home/user/gsalzer/cgt/source/%s.sol'%a for a in anch) if os.path.exists(p)]
    df=collections.Counter();cg=set()
    for l in P.map(cgtf,fp,chunksize=20):
        for t in set(l): df[t]+=1
    cg=list(df);CS=P.map(shmh,cg,chunksize=200);gi=index([m for _,m in CS])
    print('CGT sources',len(fp),'of',len(anch),'distinct fns',len(cg),flush=True)
    nb=set()
    for i,m in enumerate(Mh):
        if m is None: continue
        for j in {j for k in bands(m) for j in gi.get(k,())}:
            if (i not in nb or 'cgt_holdout_fn_j05' not in reason[i]) and jac(Sh[i],CS[j][0])>=.5:
                reason[i].add('cgt_holdout_fn_j05')
                if df[cg[j]]<5: nb.add(i)
    # val v2.3: canon equality, or estimated Jaccard (share of equal MinHash values, 126 permutations) >= .5
    vc=set();vm={}
    for l in gzip.open('/home/user/pack/val_v23_fn_canon.jsonl.gz','rt'):
        r=json.loads(l);vc.add(r['canon_sha256']);vm[r['mh_hex']]=1
    VM=[np.frombuffer(bytes.fromhex(h),dtype=np.uint64) for h in vm if h];vi=index(VM);print('val fns',len(vc),'distinct minhash',len(VM),set(map(len,VM)),flush=True)
    near=collections.Counter()
    for i,m in enumerate(Mh):
        if NT[i]<4: continue
        if canon[i] in vc: reason[i].add('val_v2.3_canon');near['canon']+=1
        elif m is not None:
            best=max((float((VM[j]==m).mean()) for j in {j for k in bands(m) for j in vi.get(k,())}),default=0)
            if best>=.5: reason[i].add('val_v2.3_minhash_j05');near['mh']+=1
            if .45<=best<.55: near['borderline']+=1
    print('val',near,flush=True)
    for s,a,e,pp,F,w in out:
        for ps,t,c in F:
            if c: reason[t].add('sealed_contract_norm')
    filebad=[set() for _ in T]
    for s,a,e,pp,F,w in out:
        if w:
            for ps,t,c in F: filebad[t]|={'same_fn_as_'+x for x in w}
    pickle.dump((Sh,Mh,canon,reason,filebad,nb),open(W+'g2.pkl','wb'))
    def clus(ids):
        g=collections.defaultdict(list)
        for i in ids:
            if Mh[i] is not None:
                for k in bands(Mh[i]): g[k].append(i)
        par={i:i for i in ids}
        def f(x):
            while par[x]!=x: par[x]=par[par[x]];x=par[x]
            return x
        for js in g.values():
            for j in js[1:]:
                a,b=f(js[0]),f(j)
                if a!=b and jac(Sh[js[0]],Sh[j])>=.5: par[b]=a
        return {i:f(i) for i in ids}
    E=lambda e:'unknown' if e<0 else '<0.5' if e<5 else '0.5-0.7' if e<8 else '>=0.8'
    es=lambda C:{k:C.get(k,0) for k in('<0.5','0.5-0.7','>=0.8','unknown')}
    NAME=dict(C1='TxOriginAuth',C2='DelegatecallUntrusted',C3='UnprotectedSelfdestruct',C4='BadRandomness',C5='UninitStoragePtr',C6='LockedEther',C7='SigReplay',C8='ArbitrarySend',A1='C4 without value transfer (proposed)',A2='A1 or hashed time/number with % (proposed)')
    res=[];keys=gzip.open(W+'cand_keys.jsonl.gz','wt')
    def part(p,srcs,full):
        fl=[o for o in out if o[0] in srcs and p in o[3]];fd=collections.Counter(x for o in fl for x in o[5]);good=[];nd=collections.Counter();n0=0;tot=set()
        for s,a,e,pp,F,w in out:
            if s not in srcs: continue
            for ps,t,c in F:
                if p not in ps: continue
                n0+=1;tot.add(t);r=set(w)|reason[t]|filebad[t]
                if NT[t]<4: r=r|{'under_4_tokens'}
                if r: 
                    for x in r: nd[x]+=1
                else: good.append((s,a,e,t))
        gx=sorted({g[3] for g in good});cl=clus(gx);era=collections.defaultdict(collections.Counter)
        for s,a,e,t in good: era[cl[t]][E(e)]+=1
        d=dict(union_clusters_clean=len(set(cl.values())),fns=len(good),fns_distinct=len(gx))
        if not full: return d
        cb=clus(sorted(tot));dirty={cb[t] for t in tot-set(gx)}
        sens=clus(sorted(t for t in tot if NT[t]>=4 and not filebad[t] and not(reason[t]-{'cgt_holdout_fn_j05'}) and t not in nb))
        S=collections.defaultdict(list)
        for s,a,e,t in good: S[t].append((s,a))
        for t,z in S.items(): keys.write(json.dumps(dict(pattern_id=p,canon_sha256=canon[t],cluster='%s-%d'%(p,cl[t]),n=len(z),addr=sorted({'%s:0x%s'%q for q in z})[:3]))+'\n')
        return dict(pattern_id=p,name=NAME[p],ast_needed=p in('C5','C6'),files=sum(not o[5] for o in fl),files_before_screens=len(fl),fns=len(good),fns_before_screens=n0,fns_distinct=len(gx),abs_fams=len(set(cb.values())),
          union_clusters_clean=d['union_clusters_clean'],union_clusters_strict=len(set(cb.values())-dirty),union_clusters_if_cgt_library_code_ignored=len(set(sens.values())),passes_300=d['union_clusters_clean']>=300,
          era_split=dict(files=es(collections.Counter(E(o[2]) for o in fl if not o[5])),fns=es(collections.Counter(E(g[2]) for g in good)),union_clusters_clean=es(collections.Counter(v.most_common(1)[0][0] for v in era.values()))),
          screens_dropped=dict(files=dict(fd),fns=dict(nd),sealed_function_key='not run',eval_gold_carves='not run'),by_source={s:part(p,{s},False) for s in('eth','disl')})
    for p in list(NAME):
        r=part(p,{'eth','disl'},True);res.append(r);print(p,r['files'],r['fns'],r['abs_fams'],'CLEAN',r['union_clusters_clean'],'strict',r['union_clusters_strict'],'libign',r['union_clusters_if_cgt_library_code_ignored'],r['era_split']['union_clusters_clean'],r['screens_dropped'],flush=True)
    keys.close();json.dump(res,open(W+'g2.json','w'),indent=1)
