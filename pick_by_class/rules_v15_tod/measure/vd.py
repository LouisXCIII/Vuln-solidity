import json,pages,mk
from multiprocessing import Pool
N=json.load(open('notwin.json')); T=json.load(open('twins.json')); tk={(t['job'][0],t['job'][2]) for t in T}
D={}
for l in open('dev5.jsonl'):
    j=json.loads(l)
    for h in j['hits']: D[j['path'],h['entry_src']]=dict(h,path=j['path'],v=j['v'])
H=[dict(x['h'],path=x['path'],v=x['v'],shape=x['h']['pid'][8:]) for x in N]
H+=[dict(D[t['job'][0],t['job'][2]],shape=t['shape'],pair=1) for t in T if t['shape'] in('HASH_PRIZE','SELLER_PRICE','SWAP_QUOTE')]
with Pool(4) as p: R=p.map(mk.one,H,2)
R=[r for r in R if 'page' in r]; json.dump(R,open('vcand.json','w')); 
import collections; print(collections.Counter((r['shape'],len(r['page'])<4000) for r in R))
