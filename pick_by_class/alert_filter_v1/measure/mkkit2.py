"""mkkit2.py STAGE GROUPS: alerts of version 2's sample for the graders. stage 1: 100 kept + 30 dropped per group; stage 2: kept 101 to the group's size"""
import json,sys,random,collections; sys.path.insert(0,'/home/user/s'); import page as PG
SL=('SWAP_ZERO','SWAP_ROLE','FEE_SWAP','LIQ_ZERO','SWAP_QUOTE'); st,gs=int(sys.argv[1]),sys.argv[2].split(',')
R=sorted((json.loads(l) for l in open('/home/user/f2/filt.jsonl')),key=lambda r:r['order']); S=[]
for g in gs:
    G=[r for r in R if ('slip' if r['pid'] in SL else 'rest')==g]; K=[r for r in G if r['keep']]; D=[r for r in G if not r['keep']]
    size=236 if len(K)>=236 else 149 if len(K)>=149 else min(100,len(K)); print(g,'kept',len(K),'dropped',len(D),'size',size)
    S+=K[:100]+D[:30] if st==1 else K[100:size]
cl=lambda p:'CallToUnknown' if p[:3]=='CTU' else 'AccessControl' if p[:3]=='ACC' else 'Timestamp' if p[:4]=='TIME' else 'TOD'
out=[]
for r in S:
    p=PG.page(open(r['p'],errors='replace').read(),r['contract'],r['function'],r['src'],cap=26000,wr=1200 if cl(r['pid'])=='TOD' else 3000)
    if not p: print('NOPAGE',r['pid'],r['contract'],r['function']); p=(r['src'],'')
    out.append(dict(id=('K' if r['keep'] else 'D')+'%04d'%r['order'],code=p[0],context=p[1],**{'class':cl(r['pid'])}))
random.Random(6+st).shuffle(out)
open(f'/home/user/f2/alerts{st}.jsonl','w').write(''.join(json.dumps(x)+'\n' for x in out))
print(len(out),sum(len(x['code'])+len(x['context']) for x in out)//4,'tokens',collections.Counter((x['id'][0],x['class']) for x in out))
