import json,re,random
from collections import defaultdict,Counter
TOK=re.compile(r'\w+|[^\w\s]')
def grams(c):
    t=TOK.findall(c); return frozenset(tuple(t[i:i+4]) for i in range(max(1,len(t)-3)))
def clusters(T):
    U=list(dict.fromkeys(T)); g=[grams(x) for x in U]; par=list(range(len(U)))
    def f(i):
        while par[i]!=i: par[i]=par[par[i]]; i=par[i]
        return i
    for i in range(len(U)):
        for j in range(i):
            a,b=len(g[i]),len(g[j])
            if 2*min(a,b)<max(a,b) or f(i)==f(j): continue
            if len(g[i]&g[j])>=.5*len(g[i]|g[j]): par[f(i)]=f(j)
    d={x:f(i) for i,x in enumerate(U)}; return [d[x] for x in T]
D=[json.loads(l) for l in open('dev.txt.jsonl')]; H=[json.loads(l) for l in open('test.txt.jsonl')]
H.sort(key=lambda x:(x['path'],x['i'])); D.sort(key=lambda x:(x['path'],x['i']))
info={}
for l in open('test.jsonl'):
    j=json.loads(l)
    for i,h in enumerate(j['hits']): info[j['path'],i]=dict(h,v=j['v'])
CAP={'SWAP_ZERO':100}; out=[]; tab={}
for P in('SWAP_ZERO','SWAP_ROLE','SWAP_QUOTE','FEE_SWAP','LIQ_ZERO','HASH_PRIZE','SELLER_PRICE'):
    pid='TOD_V15_'+P; h=[x for x in H if x['pid']==pid]; d=[x for x in D if x['pid']==pid]
    r={}
    for k in 'ps':
        c=clusters([x[k] for x in d+h]); old=set(c[:len(d)]); r[k]=(c[len(d):],old)
    c,old=r['p']; by=defaultdict(list)
    for x,k in zip(h,c):
        if k not in old: by[k].append(x)
    rnd=random.Random(20261225); ks=sorted(by); rnd.shuffle(ks); pk=[rnd.choice(by[k]) for k in ks[:CAP.get(P,50)]]
    t=tab[P]=dict(alerts=len(h),files=len({x['path'] for x in h}),clusters=len(set(c)),new_clusters=len(by),picked=len(pk),sink_clusters=len(set(r['s'][0])),new_sink_clusters=len(set(r['s'][0])-r['s'][1]))
    sc=dict(zip([(x['path'],x['i']) for x in h],r['s'][0])); t['picked_sink_clusters']=len({sc[x['path'],x['i']] for x in pk})
    print(P,t,flush=True)
    for x in pk: out.append(dict(info[x['path'],x['i']],path=x['path'],i=x['i'],shape=P))
json.dump(out,open('pick.json','w')); json.dump(tab,open('table.json','w'))
