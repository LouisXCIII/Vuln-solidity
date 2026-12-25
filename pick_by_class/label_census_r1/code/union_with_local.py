"""Union of the two censuses: dedupe by canon_sha256, then the same gate on the union. Local rows have no shingles: Jaccard is exact between two cloud
functions, else the share of equal MinHash values (126). Counts only."""
import sys,json,gzip,pickle,collections
sys.path.insert(0,'/home/user/w');from load_local_script import X
import numpy as np
W='/home/user/w/';Sh,Mh,canon,reason,fb,nb=pickle.load(open(W+'g2.pkl','rb'));ix={c:i for i,c in enumerate(canon)}
CL=collections.defaultdict(set);LO=collections.defaultdict(dict)
for l in gzip.open(W+'cand_keys.jsonl.gz','rt'):
    r=json.loads(l);CL[r['pattern_id']].add(r['canon_sha256'])
for l in gzip.open(W+'local_canon.jsonl.gz','rt'):
    r=json.loads(l);LO[r['cand']][r['canon_sha256']]=np.frombuffer(bytes.fromhex(r['mh_hex']),dtype=np.uint64)
# integrity: same canon must give the same MinHash on both sides
sm=[(Mh[ix[c]]==m).all() for d in LO.values() for c,m in d.items() if c in ix and Mh[ix[c]] is not None];print('same canon on both sides',len(sm),'same MinHash',sum(sm))
res={}
def clus(ids,mh,sh):
    par={i:i for i in ids}
    def f(x):
        while par[x]!=x: par[x]=par[par[x]];x=par[x]
        return x
    g=collections.defaultdict(list)
    for i in ids:
        if mh[i] is not None:
            for b in range(X.B): g[(b,mh[i][b*X.RW:(b+1)*X.RW].tobytes())].append(i)
    for js in g.values():
        for j in js[1:]:
            a,b=f(js[0]),f(j)
            if a==b: continue
            x,y=js[0],j
            J=len(sh[x]&sh[y])/len(sh[x]|sh[y]) if x in sh and y in sh else float((mh[x]==mh[y]).mean())
            if J>=.5: par[b]=a
    return {i:f(i) for i in ids}
for p in sorted(LO):
    p0=p[:2];mh=dict(LO[p]);sh={}
    for c in CL[p0]: mh[c]=Mh[ix[c]];sh[c]=Sh[ix[c]]
    ids=sorted(mh);c=clus(ids,mh,sh);L={c[i] for i in LO[p]};K={c[i] for i in CL[p0]}
    # cloud functions that the cloud screens dropped but local kept
    bad=[i for i in LO[p] if i in ix and (reason[ix[i]] or fb[ix[i]])]
    dirty={c[i] for i in bad}
    res[p0]=dict(local_functions=len(LO[p]),cloud_functions=len(CL[p0]),same_function=len(set(LO[p])&CL[p0]),local_clusters=len(L),cloud_clusters=len(K),shared_clusters=len(L&K),union_clusters=len(L|K),local_functions_the_cloud_screens_drop=len(bad),union_clusters_without_them=len((L|K)-dirty),passes_300=len((L|K)-dirty)>=300)
    print(p0,res[p0],flush=True)
json.dump(res,open(W+'union.json','w'),indent=1)
