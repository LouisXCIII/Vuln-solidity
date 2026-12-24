# one alert per new cluster (4-gram Jaccard >= 0.5; clusters that also hold a development alert are left out), seed 20261224
import json,random,re,sys;sys.path.insert(0,'bin')
import sample as S,ctx as C,facts
CAP={'Timestamp':200,'Reentrancy':175}
H=[x for f in sys.argv[2:] for x in json.load(open(f))]; dev=[x for f in('dev1.hits.json','dev2.hits.json','fresh.hits.json') for x in json.load(open(f))]; out=[]
for cls,p in (('Timestamp','TIME'),('Reentrancy','REEN')):
    u={};[u.setdefault(x['fh'],x) for x in H if x['pid'].startswith(p)]; h=list(u.values()); d=[x for x in dev if x['pid'].startswith(p)]
    c=S.clusters(d+h); old=set(c[:len(d)]); c=c[len(d):]; by={}
    for x,k in zip(h,c):
        if k not in old: by.setdefault(k,[]).append(x)
    rnd=random.Random(20261224); ks=sorted(by); rnd.shuffle(ks); pick=[rnd.choice(by[k]) for k in ks[:CAP[cls]]]
    print(cls,'alerts',len(h),'clusters',len(set(c)),'new clusters',len(by),'picked',len(pick))
    for x in pick:
        F,v=C.load(x['id']);con,fn=C.find(F,x);t,left,_=C.render(F,con,fn,v,60000,ts=cls=='Timestamp')
        out.append(dict(x,cls=cls,page=t,left=left,ext=facts.ext(F,con,fn),size=len(by[[k for k in by if x in by[k]][0]])))
json.dump(out,open(sys.argv[1],'w')); print('not shown in full:',sum(bool(x['left']) for x in out),'tokens',sum(len(x['page']) for x in out)//4,'max',max(len(x['page']) for x in out))
open('alerts_v2.jsonl','w').write('\n'.join(json.dumps(dict(id='b%03d'%i,**{'class':x['cls']},code=x['page'],context=('Not shown: '+', '.join(x['left'])) if x['left'] else '')) for i,x in enumerate(out))+'\n')
