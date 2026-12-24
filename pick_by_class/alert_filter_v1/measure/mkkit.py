import json,sys,collections; sys.path.insert(0,'/home/user/s'); import page as PG
R=sorted((json.loads(l) for l in open('/home/user/fresh/filt.jsonl')),key=lambda r:r['order'])
K=[r for r in R if r['keep']]; D=[r for r in R if not r['keep']]
a,b=(0,100) if sys.argv[1]=='1' else (100,193); S=K[a:b]+(D[:30] if a==0 else [])
cl=lambda p:'CallToUnknown' if p[:3]=='CTU' else 'AccessControl' if p[:3]=='ACC' else 'Timestamp' if p[:4]=='TIME' else 'TOD'
out=[]
for r in S:
    p=PG.page(open(r['p'],errors='replace').read(),r['contract'],r['function'],r['src'],cap=26000,wr=1200 if cl(r['pid'])=='TOD' else 3000)
    if not p: print('NOPAGE',r['pid'],r['contract'],r['function']); p=(r['src'],'')
    out.append(dict(id=('K' if r['keep'] else 'D')+'%03d'%r['order'],code=p[0],context=p[1],**{'class':cl(r['pid'])}))
import random; random.Random(5).shuffle(out)
open(f'/home/user/fresh/alerts{sys.argv[1]}.jsonl','w').write(''.join(json.dumps(x)+'\n' for x in out))
L=sorted(len(x['code'])+len(x['context']) for x in out); print(len(out),sum(L)//4,'tokens',L[-8:],sum('// CUT' in x['context'] for x in out),collections.Counter((x['id'][0],x['class']) for x in out))
