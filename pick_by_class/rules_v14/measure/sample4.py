# round 4: one alert per new cluster (4-gram Jaccard >= 0.5 on the function text; clusters that hold a development alert are left out), seed 20261228
# sample4.py OUT HITS...  tiers: Timestamp, main (HOOK VALUE TARGET WINDOW), limit (LIMIT)
import json,random,re,sys;sys.path.insert(0,'bin')
import sample as S,ctx as C,facts
from ctxline import line
CAP={'Timestamp':100,'main':150,'limit':40}
tier=lambda x:'Timestamp' if x['pid'][0]=='T' else 'limit' if x['pid'].endswith('LIMIT') else 'main'
H=[x for f in sys.argv[2:] for x in json.load(open(f))]
dev=[x for f in('r3.hits.json','allnew.r3.json','allnew.json','more.json','fresh_v14.hits.json','dev2b.hits.json','r2eth.hits.json','r2bsc.hits.json','dev1.hits.json','dev2.hits.json','n47.json') for x in json.load(open(f))]
dfh={(x['pid'][0],x['fh']) for x in dev if 'fh' in x}; out=[]
for cls in 'TR':
    u={};[u.setdefault(x['fh'],x) for x in H if x['pid'][0]==cls and (cls,x['fh']) not in dfh]; h=list(u.values()); d=list({x['code']:x for x in dev if x['pid'][0]==cls}.values())
    c=S.clusters(d+h); old=set(c[:len(d)]); c=c[len(d):]; by={}
    for x,k in zip(h,c):
        if k not in old: by.setdefault(k,[]).append(x)
    for t in (('Timestamp',) if cls=='T' else ('main','limit')):
        g={k:[x for x in v if tier(x)==t] for k,v in by.items()}; g={k:v for k,v in g.items() if v}
        if t=='limit': g={k:v for k,v in g.items() if all(tier(x)=='limit' for x in by[k])}      # a cluster with a main alert counts there
        rnd=random.Random(20261228); ks=sorted(g); rnd.shuffle(ks); pick=[(k,rnd.choice(g[k])) for k in ks[:CAP[t]]]
        print(t,'new unique alerts',sum(tier(x)==t for x in h),'new clusters',len(g),'picked',len(pick))
        for k,x in pick:
            F,v=C.load(x['id']);con,fn=C.find(F,x);p,left,_=C.render(F,con,fn,v,60000,ts=cls=='T',via=x.get('via'),slot=x.get('slot'))
            out.append(dict(x,cls={'T':'Timestamp','R':'Reentrancy'}[cls],tier=t,page=p,left=left,ext=facts.ext(F,con,fn),size=len(g[k])))
random.Random(7).shuffle(out)
json.dump(out,open(sys.argv[1],'w')); print('not shown in full:',sum(bool(x['left']) for x in out),'tokens',sum(len(x['page']) for x in out)//4,'max',max(len(x['page']) for x in out))
open('alerts_v4.jsonl','w').write('\n'.join(json.dumps(dict(id='d%03d'%i,**{'class':x['cls']},code=x['page'],context=line(x['page'])+(' Not shown: '+', '.join(x['left']) if x['left'] else ''))) for i,x in enumerate(out))+'\n')
