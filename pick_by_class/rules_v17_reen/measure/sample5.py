# round 5: one alert per new cluster (4-gram Jaccard >= 0.5 on the function text; clusters that hold a development alert are left out), seed 20261230. sample5.py HITS...
import json,random,sys;sys.path.insert(0,'bin')
import sample as S,ctx as C,facts
from ctxline import line
CAP={'NFT_OUT':46,'other':20}
grp=lambda x:'NFT_OUT' if x['pid'].endswith('NFT_OUT') else 'other'
H=[x for f in sys.argv[1:] for x in json.load(open(f))]
dev=list({x['fh']:x for f in('v17h.1.json','v17h.json','v17a.json') for x in json.load(open(f))}.values());old={x['fh'] for x in dev};out=[]
for g in CAP:
    h=[x for x in H if grp(x)==g and x['fh'] not in old];c=S.clusters(dev+h);bad=set(c[:len(dev)]);by={}
    for x,k in zip(h,c[len(dev):]):
        if k not in bad: by.setdefault(k,[]).append(x)
    rnd=random.Random(20261230);ks=sorted(by);rnd.shuffle(ks)
    print(g,'alerts',sum(grp(x)==g for x in H),'not a development function',len(h),'new clusters',len(ks),'picked',min(len(ks),CAP[g]))
    for k in ks[:CAP[g]]:
        x=rnd.choice(by[k]);F,v=C.load(x['id']);con,fn=C.find(F,x);p,left,_=C.render(F,con,fn,v,60000,via=x.get('via'),slot=x['slot'])
        out.append(dict(x,cls='Reentrancy',tier=g,page=p,left=left,ext=facts.ext(F,con,fn),size=len(by[k])))
random.Random(7).shuffle(out);json.dump(out,open('r5.pick.json','w'))
open('alerts_v5.jsonl','w').write('\n'.join(json.dumps(dict(id='k%03d'%i,**{'class':'Reentrancy'},code=x['page'],context=line(x['page'])+(' Not shown: '+', '.join(x['left']) if x['left'] else ''))) for i,x in enumerate(out))+'\n')
print('pages',len(out),'tokens',sum(len(x['page']) for x in out)//4)
